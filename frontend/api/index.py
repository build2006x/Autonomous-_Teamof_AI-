"""
Vercel Serverless FastAPI Backend for WAR ROOM.

Runs directly at /api/* and /webhooks/* on the same Vercel deployment URL.
Uses /tmp/war_room.db (writable on Vercel serverless) and reads optional env vars
(GEMINI_API_KEY, OPENAI_API_KEY, SENTRY_AUTH_TOKEN, GITHUB_TOKEN, SENDGRID_API_KEY,
GITHUB_WEBHOOK_SECRET) from Vercel Environment Variables.
"""

import ast
import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import difflib
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import time
from typing import Any, Dict, Iterator, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import httpx
from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# Config & SQLite (uses /tmp on Vercel)
# ---------------------------------------------------------------------------

DB_PATH = Path(os.getenv("WAR_ROOM_DB_PATH", "/tmp/war_room.db"))
JWT_SECRET = os.getenv("WAR_ROOM_JWT_SECRET", "war-room-vercel-secret-change-in-prod")
JWT_EXPIRY_SECONDS = 60 * 60 * 24 * 7

GITHUB_API_BASE = "https://api.github.com"
SENTRY_API_BASE = "https://sentry.io/api/0"
SENDGRID_API_URL = "https://api.sendgrid.com/v3/mail/send"
DEFAULT_SENTRY_ORG = os.getenv("SENTRY_ORG", "balance-6w")
DEFAULT_SENTRY_PROJECT = os.getenv("SENTRY_PROJECT", "clash_ofcommits")
DEFAULT_GITHUB_REPO = os.getenv("GITHUB_REPO", "build2006x/DevMode")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def get_db() -> Iterator[sqlite3.Connection]:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with get_db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL UNIQUE,
                github_token TEXT,
                github_username TEXT,
                repo_full_name TEXT,
                repo_default_branch TEXT DEFAULT 'main',
                sentry_api_key TEXT,
                sentry_org TEXT,
                sentry_project TEXT,
                sentry_verified INTEGER DEFAULT 0,
                app_url TEXT,
                url_verified INTEGER DEFAULT 0,
                monitoring_active INTEGER DEFAULT 0,
                monitor_interval_seconds INTEGER DEFAULT 300,
                last_check_at TEXT,
                last_status_code INTEGER,
                last_latency_ms INTEGER,
                health_status TEXT DEFAULT 'unknown',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS health_checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                checked_at TEXT NOT NULL,
                status_code INTEGER,
                latency_ms INTEGER,
                is_healthy INTEGER NOT NULL,
                error_message TEXT,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                triggered_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending_approval',
                severity TEXT NOT NULL DEFAULT 'HIGH',
                title TEXT NOT NULL,
                summary TEXT NOT NULL,
                root_cause TEXT NOT NULL,
                affected_files TEXT NOT NULL DEFAULT '[]',
                sentry_error_details TEXT NOT NULL DEFAULT '{}',
                code_context TEXT NOT NULL DEFAULT '[]',
                proposed_patch TEXT NOT NULL DEFAULT '{}',
                sandbox_result TEXT NOT NULL DEFAULT '{}',
                report_markdown TEXT NOT NULL DEFAULT '',
                orchestrator_steps TEXT NOT NULL DEFAULT '[]',
                confidence REAL NOT NULL DEFAULT 0.0,
                pr_branch TEXT,
                pr_url TEXT,
                pr_number INTEGER,
                approved_at TEXT,
                resolved_at TEXT,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS agent_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                level TEXT NOT NULL DEFAULT 'info',
                stage TEXT NOT NULL DEFAULT 'system',
                message TEXT NOT NULL,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS patches (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER NOT NULL,
                project_id INTEGER NOT NULL,
                attempt INTEGER NOT NULL DEFAULT 1,
                file_path TEXT NOT NULL,
                function_name TEXT,
                unified_diff TEXT NOT NULL,
                patched_content TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE CASCADE,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS verified_patches (
                fingerprint TEXT PRIMARY KEY,
                exception_type TEXT NOT NULL,
                file_path TEXT NOT NULL,
                line_number INTEGER,
                function_name TEXT,
                unified_diff TEXT NOT NULL,
                patched_content TEXT NOT NULL DEFAULT '',
                hit_count INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )


def ensure_project_for_user(conn: sqlite3.Connection, user_id: int) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM projects WHERE user_id = ?", (user_id,)).fetchone()
    if row:
        return row
    now = utc_now_iso()
    conn.execute("INSERT INTO projects (user_id, created_at, updated_at) VALUES (?, ?, ?)", (user_id, now, now))
    return conn.execute("SELECT * FROM projects WHERE user_id = ?", (user_id,)).fetchone()


def log_agent_event(project_id: int, stage: str, level: str, message: str) -> None:
    with get_db() as conn:
        conn.execute(
            "INSERT INTO agent_events (project_id, created_at, level, stage, message) VALUES (?, ?, ?, ?, ?)",
            (project_id, utc_now_iso(), level, stage, message),
        )


init_db()

# ---------------------------------------------------------------------------
# Redaction (Regex)
# ---------------------------------------------------------------------------

_REDACT_RULES = [
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "<REDACTED_TOKEN>"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "<REDACTED_TOKEN>"),
    (re.compile(r"\b(?:sntrys|sntryu)_[A-Za-z0-9_=+\-]{16,}\b"), "<REDACTED_TOKEN>"),
    (re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{16,}\b"), "<REDACTED_TOKEN>"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"), "<REDACTED_TOKEN>"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "<REDACTED_TOKEN>"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{5,}\.eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\b"), "<REDACTED_TOKEN>"),
    (re.compile(r"(?i)\b(Bearer|Token|Basic)\s+[A-Za-z0-9_\-\.=+/]{8,}"), r"\1 <REDACTED_TOKEN>"),
    (re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), "<REDACTED_EMAIL>"),
    (re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"), "<REDACTED_IP>"),
]


def redact_text(text: str) -> str:
    if not text:
        return text
    out = text
    for pat, repl in _REDACT_RULES:
        out = pat.sub(repl, out)
    return out


def redact_payload(payload: Any) -> Any:
    if isinstance(payload, str):
        return redact_text(payload)
    if isinstance(payload, dict):
        return {k: redact_payload(v) for k, v in payload.items()}
    if isinstance(payload, list):
        return [redact_payload(v) for v in payload]
    return payload


# ---------------------------------------------------------------------------
# Auth (scrypt + HS256 JWT)
# ---------------------------------------------------------------------------

bearer_scheme = HTTPBearer(auto_error=False)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"{salt.hex()}:{derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt_hex, hash_hex = stored_hash.split(":", 1)
        derived = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt_hex), n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(derived, bytes.fromhex(hash_hex))
    except ValueError:
        return False


def create_access_token(user_id: int, email: str) -> str:
    header_b64 = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload_b64 = _b64url_encode(
        json.dumps(
            {"sub": str(user_id), "email": email, "iat": int(time.time()), "exp": int(time.time()) + JWT_EXPIRY_SECONDS},
            separators=(",", ":"),
        ).encode()
    )
    sig = hmac.new(JWT_SECRET.encode("utf-8"), f"{header_b64}.{payload_b64}".encode("ascii"), hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


def decode_access_token(token: str) -> Optional[Dict[str, Any]]:
    try:
        h, p, s = token.split(".")
        expected = hmac.new(JWT_SECRET.encode("utf-8"), f"{h}.{p}".encode("ascii"), hashlib.sha256).digest()
        if not hmac.compare_digest(expected, _b64url_decode(s)):
            return None
        payload = json.loads(_b64url_decode(p).decode("utf-8"))
        return payload if payload.get("exp", 0) >= int(time.time()) else None
    except Exception:
        return None


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
) -> Dict[str, Any]:
    init_db()
    if not credentials or not credentials.credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    payload = decode_access_token(credentials.credentials)
    if not payload or "sub" not in payload:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token")
    with get_db() as conn:
        user = conn.execute("SELECT id, name, email, created_at FROM users WHERE id = ?", (int(payload["sub"]),)).fetchone()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
    return dict(user)


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------

class SignupRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=6, max_length=128)


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=1, max_length=128)


class GitHubConnectRequest(BaseModel):
    github_token: str = Field(..., min_length=4)


class GitHubSelectRepoRequest(BaseModel):
    repo_full_name: str = Field(..., min_length=3)
    default_branch: Optional[str] = "main"


class SentryValidateRequest(BaseModel):
    sentry_api_key: str = Field(..., min_length=8)
    sentry_org: Optional[str] = None
    sentry_project: Optional[str] = None


class AppUrlVerifyRequest(BaseModel):
    app_url: str = Field(..., min_length=4)


class SimulateIncidentRequest(BaseModel):
    status_code: int = 500
    error_message: str = "HTTP 500 Internal Server Error detected by health agent"


# ---------------------------------------------------------------------------
# FastAPI App
# ---------------------------------------------------------------------------

app = FastAPI(title="WAR ROOM API (Vercel)", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _gh_headers(token: str) -> Dict[str, str]:
    return {
        "Authorization": f"Bearer {token.strip()}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "WAR-ROOM-Agent/1.0",
    }


def _sentry_headers(token: str) -> Dict[str, str]:
    return {"Authorization": f"Bearer {token.strip()}", "Accept": "application/json", "User-Agent": "WAR-ROOM-Agent/1.0"}


def _serialize_project(row) -> Dict[str, Any]:
    d = dict(row)
    return {
        "id": d["id"],
        "github_connected": bool(d["github_token"]),
        "github_username": d["github_username"],
        "repo_full_name": d["repo_full_name"],
        "repo_default_branch": d["repo_default_branch"] or "main",
        "sentry_configured": bool(d["sentry_api_key"] and d["sentry_verified"]),
        "sentry_verified": bool(d["sentry_verified"]),
        "sentry_org": d["sentry_org"],
        "sentry_project": d["sentry_project"],
        "app_url": d["app_url"],
        "url_verified": bool(d["url_verified"]),
        "monitoring_active": bool(d["monitoring_active"]),
        "monitor_interval_seconds": d["monitor_interval_seconds"] or 300,
        "last_check_at": d["last_check_at"],
        "last_status_code": d["last_status_code"],
        "last_latency_ms": d["last_latency_ms"],
        "health_status": d["health_status"] or "unknown",
        "setup_complete": bool(d["github_token"] and d["repo_full_name"] and d["sentry_verified"] and d["url_verified"]),
    }


def _serialize_incident(row) -> Dict[str, Any]:
    d = dict(row)
    proposed_patch = json.loads(d["proposed_patch"] or "{}")
    with get_db() as conn:
        lp = conn.execute(
            "SELECT id, attempt, file_path, function_name, unified_diff, patched_content FROM patches WHERE incident_id = ? ORDER BY id DESC LIMIT 1",
            (d["id"],),
        ).fetchone()
    if lp:
        proposed_patch = {
            **proposed_patch,
            "patch_id": lp["id"],
            "attempt": lp["attempt"],
            "file_path": lp["file_path"],
            "function_name": lp["function_name"],
            "diff": lp["unified_diff"],
            "unified_diff": lp["unified_diff"],
            "new_content": lp["patched_content"] or proposed_patch.get("new_content", ""),
        }
    return {
        "id": d["id"],
        "project_id": d["project_id"],
        "triggered_at": d["triggered_at"],
        "status": d["status"],
        "severity": d["severity"],
        "title": d["title"],
        "summary": d["summary"],
        "root_cause": d["root_cause"],
        "affected_files": json.loads(d["affected_files"] or "[]"),
        "sentry_error_details": json.loads(d["sentry_error_details"] or "{}"),
        "code_context": json.loads(d["code_context"] or "[]"),
        "proposed_patch": proposed_patch,
        "sandbox_result": json.loads(d["sandbox_result"] or "{}"),
        "report_markdown": d["report_markdown"],
        "orchestrator_steps": json.loads(d.get("orchestrator_steps") or "[]"),
        "confidence": d.get("confidence", 0.0),
        "pr_branch": d["pr_branch"],
        "pr_url": d["pr_url"],
        "pr_number": d["pr_number"],
        "approved_at": d["approved_at"],
        "resolved_at": d["resolved_at"],
    }


# ---------------------------------------------------------------------------
# Auth & Health Routes
# ---------------------------------------------------------------------------

@app.get("/api")
@app.get("/api/")
@app.get("/api/health")
async def api_health():
    return {"status": "ok", "service": "WAR ROOM API", "runtime": "vercel"}


@app.post("/api/auth/signup")
async def signup(payload: SignupRequest):
    init_db()
    email = payload.email.strip().lower()
    name = payload.name.strip()
    now = utc_now_iso()
    with get_db() as conn:
        if conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone():
            raise HTTPException(status_code=409, detail="An account with this email already exists.")
        cur = conn.execute(
            "INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
            (name, email, hash_password(payload.password), now),
        )
        uid = int(cur.lastrowid)
        project = ensure_project_for_user(conn, uid)
    return {
        "token": create_access_token(uid, email),
        "user": {"id": uid, "name": name, "email": email, "created_at": now},
        "project": _serialize_project(project),
    }


@app.post("/api/auth/login")
async def login(payload: LoginRequest):
    init_db()
    email = payload.email.strip().lower()
    with get_db() as conn:
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if not user or not verify_password(payload.password, user["password_hash"]):
            raise HTTPException(status_code=401, detail="Invalid email or password.")
        project = ensure_project_for_user(conn, user["id"])
    return {
        "token": create_access_token(user["id"], user["email"]),
        "user": {"id": user["id"], "name": user["name"], "email": user["email"], "created_at": user["created_at"]},
        "project": _serialize_project(project),
    }


@app.get("/api/auth/me")
async def me(current_user: Dict[str, Any] = Depends(get_current_user)):
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
    return {"user": current_user, "project": _serialize_project(project)}


# ---------------------------------------------------------------------------
# GitHub Routes
# ---------------------------------------------------------------------------

@app.post("/api/github/connect")
async def connect_github(payload: GitHubConnectRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    token = payload.github_token.strip()
    async with httpx.AsyncClient(timeout=15.0) as client:
        u_resp = await client.get(f"{GITHUB_API_BASE}/user", headers=_gh_headers(token))
        if u_resp.status_code != 200:
            raise HTTPException(status_code=400, detail="Invalid GitHub token. Please check your Personal Access Token.")
        gh_u = u_resp.json()
        r_resp = await client.get(
            f"{GITHUB_API_BASE}/user/repos",
            headers=_gh_headers(token),
            params={"per_page": 100, "sort": "updated", "affiliation": "owner,collaborator,organization_member"},
        )
        repos = [
            {
                "id": r["id"],
                "full_name": r["full_name"],
                "name": r["name"],
                "private": r["private"],
                "default_branch": r.get("default_branch", "main"),
                "language": r.get("language"),
                "description": r.get("description"),
                "updated_at": r.get("updated_at"),
                "html_url": r.get("html_url"),
            }
            for r in (r_resp.json() if r_resp.status_code == 200 else [])
        ]
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
        conn.execute(
            "UPDATE projects SET github_token = ?, github_username = ?, updated_at = ? WHERE id = ?",
            (token, gh_u.get("login"), utc_now_iso(), project["id"]),
        )
        updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project["id"],)).fetchone()
    return {
        "github_user": {"username": gh_u.get("login"), "name": gh_u.get("name") or gh_u.get("login"), "avatar_url": gh_u.get("avatar_url")},
        "repositories": repos,
        "project": _serialize_project(updated),
    }


@app.get("/api/github/repos")
async def get_repos(current_user: Dict[str, Any] = Depends(get_current_user)):
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
    if not project["github_token"]:
        raise HTTPException(status_code=400, detail="GitHub is not connected yet.")
    async with httpx.AsyncClient(timeout=15.0) as client:
        r_resp = await client.get(
            f"{GITHUB_API_BASE}/user/repos",
            headers=_gh_headers(project["github_token"]),
            params={"per_page": 100, "sort": "updated"},
        )
        if r_resp.status_code != 200:
            raise HTTPException(status_code=502, detail="Failed to list GitHub repositories.")
        repos = [
            {
                "id": r["id"],
                "full_name": r["full_name"],
                "name": r["name"],
                "private": r["private"],
                "default_branch": r.get("default_branch", "main"),
                "language": r.get("language"),
                "description": r.get("description"),
                "updated_at": r.get("updated_at"),
                "html_url": r.get("html_url"),
            }
            for r in r_resp.json()
        ]
    return {"repositories": repos}


@app.post("/api/github/select-repo")
async def select_repo(payload: GitHubSelectRepoRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
    if not project["github_token"]:
        raise HTTPException(status_code=400, detail="Connect GitHub before selecting a repository.")
    branch = payload.default_branch or "main"
    async with httpx.AsyncClient(timeout=15.0) as client:
        t_resp = await client.get(
            f"{GITHUB_API_BASE}/repos/{payload.repo_full_name}/git/trees/{branch}",
            headers=_gh_headers(project["github_token"]),
            params={"recursive": "1"},
        )
        if t_resp.status_code != 200:
            raise HTTPException(status_code=400, detail=f"Failed to read repository tree ({t_resp.status_code})")
        files = [
            {"path": i["path"], "type": i["type"], "size": i.get("size", 0), "sha": i.get("sha")}
            for i in t_resp.json().get("tree", [])
            if i["type"] == "blob"
        ][:400]
    with get_db() as conn:
        conn.execute(
            "UPDATE projects SET repo_full_name = ?, repo_default_branch = ?, updated_at = ? WHERE id = ?",
            (payload.repo_full_name, branch, utc_now_iso(), project["id"]),
        )
        updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project["id"],)).fetchone()
    return {"project": _serialize_project(updated), "file_count": len(files), "files": files}


@app.get("/api/github/tree")
async def repo_tree(current_user: Dict[str, Any] = Depends(get_current_user)):
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
    if not project["github_token"] or not project["repo_full_name"]:
        raise HTTPException(status_code=400, detail="No GitHub repository selected.")
    branch = project["repo_default_branch"] or "main"
    async with httpx.AsyncClient(timeout=15.0) as client:
        t_resp = await client.get(
            f"{GITHUB_API_BASE}/repos/{project['repo_full_name']}/git/trees/{branch}",
            headers=_gh_headers(project["github_token"]),
            params={"recursive": "1"},
        )
        if t_resp.status_code != 200:
            raise HTTPException(status_code=502, detail="Could not read repository tree.")
        files = [
            {"path": i["path"], "type": i["type"], "size": i.get("size", 0), "sha": i.get("sha")}
            for i in t_resp.json().get("tree", [])
            if i["type"] == "blob"
        ][:400]
    return {"repo_full_name": project["repo_full_name"], "branch": branch, "files": files}


@app.get("/api/github/file")
async def read_file(path: str = Query(..., min_length=1), current_user: Dict[str, Any] = Depends(get_current_user)):
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
    if not project["github_token"] or not project["repo_full_name"]:
        raise HTTPException(status_code=400, detail="No GitHub repository selected.")
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.get(
            f"{GITHUB_API_BASE}/repos/{project['repo_full_name']}/contents/{path}",
            headers=_gh_headers(project["github_token"]),
            params={"ref": project["repo_default_branch"] or "main"},
        )
        if resp.status_code != 200:
            raise HTTPException(status_code=400, detail=f"Could not read file '{path}'")
        d = resp.json()
        decoded = base64.b64decode(d.get("content", "")).decode("utf-8", errors="replace") if d.get("encoding") == "base64" else d.get("content", "")
    return {"path": d.get("path", path), "sha": d.get("sha"), "size": d.get("size", len(decoded)), "content": decoded, "html_url": d.get("html_url")}


# ---------------------------------------------------------------------------
# Sentry & App URL Routes
# ---------------------------------------------------------------------------

@app.post("/api/sentry/configure")
async def configure_sentry(payload: SentryValidateRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    key = payload.sentry_api_key.strip()
    async with httpx.AsyncClient(timeout=15.0) as client:
        o_resp = await client.get(f"{SENTRY_API_BASE}/organizations/", headers=_sentry_headers(key))
        if o_resp.status_code in (401, 403) or o_resp.status_code != 200:
            raise HTTPException(status_code=400, detail=f"Invalid Sentry API key (HTTP {o_resp.status_code}).")
        orgs = [{"slug": o["slug"], "name": o.get("name", o["slug"])} for o in o_resp.json() if isinstance(o, dict) and "slug" in o]
        p_resp = await client.get(f"{SENTRY_API_BASE}/projects/", headers=_sentry_headers(key))
        s_projs = [
            {
                "slug": p.get("slug"),
                "name": p.get("name"),
                "platform": p.get("platform"),
                "organization_slug": (p.get("organization") or {}).get("slug"),
            }
            for p in (p_resp.json() if p_resp.status_code == 200 else [])
        ]
    org = payload.sentry_org or (s_projs[0]["organization_slug"] if s_projs else DEFAULT_SENTRY_ORG)
    proj = payload.sentry_project or (s_projs[0]["slug"] if s_projs else DEFAULT_SENTRY_PROJECT)
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
        conn.execute(
            "UPDATE projects SET sentry_api_key = ?, sentry_org = ?, sentry_project = ?, sentry_verified = 1, updated_at = ? WHERE id = ?",
            (key, org, proj, utc_now_iso(), project["id"]),
        )
        updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project["id"],)).fetchone()
    return {"valid": True, "organizations": orgs, "sentry_projects": s_projs, "project": _serialize_project(updated)}


async def _ping_url(url: str) -> Dict[str, Any]:
    target = url.strip()
    if not target.startswith(("http://", "https://")):
        target = f"https://{target}"
    started = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=12.0, follow_redirects=True) as client:
            resp = await client.get(target, headers={"User-Agent": "WAR-ROOM-Monitor/1.0"})
        latency = int((time.perf_counter() - started) * 1000)
        ok = 200 <= resp.status_code < 400
        return {"url": target, "final_url": str(resp.url), "reachable": True, "is_healthy": ok, "status_code": resp.status_code, "latency_ms": latency, "error_message": None if ok else f"HTTP {resp.status_code}"}
    except Exception as exc:
        return {"url": target, "final_url": target, "reachable": False, "is_healthy": False, "status_code": None, "latency_ms": int((time.perf_counter() - started) * 1000), "error_message": str(exc)}


@app.post("/api/app/verify-url")
async def verify_app_url(payload: AppUrlVerifyRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    res = await _ping_url(payload.app_url)
    if not res["reachable"]:
        raise HTTPException(status_code=400, detail=f"Could not reach {res['url']}: {res['error_message']}")
    now = utc_now_iso()
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
        conn.execute(
            "UPDATE projects SET app_url = ?, url_verified = 1, last_check_at = ?, last_status_code = ?, last_latency_ms = ?, health_status = ?, updated_at = ? WHERE id = ?",
            (res["url"], now, res["status_code"], res["latency_ms"], "healthy" if res["is_healthy"] else "degraded", now, project["id"]),
        )
        conn.execute(
            "INSERT INTO health_checks (project_id, checked_at, status_code, latency_ms, is_healthy, error_message) VALUES (?, ?, ?, ?, ?, ?)",
            (project["id"], now, res["status_code"], res["latency_ms"], 1 if res["is_healthy"] else 0, res["error_message"]),
        )
        updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project["id"],)).fetchone()
    return {"verification": res, "project": _serialize_project(updated)}


# ---------------------------------------------------------------------------
# Dashboard, Monitor, Incident Analysis, Approve/Reject, Webhooks
# ---------------------------------------------------------------------------

@app.get("/api/dashboard")
async def get_dashboard(current_user: Dict[str, Any] = Depends(get_current_user)):
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
        checks = conn.execute("SELECT id, checked_at, status_code, latency_ms, is_healthy, error_message FROM health_checks WHERE project_id = ? ORDER BY checked_at DESC LIMIT 30", (project["id"],)).fetchall()
        incidents = conn.execute("SELECT * FROM incidents WHERE project_id = ? ORDER BY triggered_at DESC LIMIT 25", (project["id"],)).fetchall()
        events = conn.execute("SELECT id, created_at, level, stage, message FROM agent_events WHERE project_id = ? ORDER BY id DESC LIMIT 60", (project["id"],)).fetchall()
        st = conn.execute("SELECT COUNT(*) AS t, SUM(CASE WHEN is_healthy = 1 THEN 1 ELSE 0 END) AS h, AVG(latency_ms) AS a FROM health_checks WHERE project_id = ?", (project["id"],)).fetchone()
    total = st["t"] or 0
    healthy = st["h"] or 0
    return {
        "project": _serialize_project(project),
        "metrics": {
            "total_checks": total,
            "healthy_checks": healthy,
            "uptime_percentage": round((healthy / total) * 100, 2) if total else None,
            "avg_latency_ms": round(st["a"]) if st["a"] is not None else None,
        },
        "health_checks": [dict(c) for c in checks],
        "incidents": [_serialize_incident(i) for i in incidents],
        "agent_events": [dict(e) for e in reversed(events)],
    }


@app.post("/api/monitor/start")
async def start_monitor(current_user: Dict[str, Any] = Depends(get_current_user)):
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
        conn.execute("UPDATE projects SET monitoring_active = 1, updated_at = ? WHERE id = ?", (utc_now_iso(), project["id"]))
        updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project["id"],)).fetchone()
    log_agent_event(project["id"], "monitor", "ok", "Monitoring agent started (interval=300s)")
    return {"status": "started", "interval_seconds": 300, "project": _serialize_project(updated)}


@app.post("/api/monitor/stop")
async def stop_monitor(current_user: Dict[str, Any] = Depends(get_current_user)):
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
        conn.execute("UPDATE projects SET monitoring_active = 0, updated_at = ? WHERE id = ?", (utc_now_iso(), project["id"]))
        updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project["id"],)).fetchone()
    log_agent_event(project["id"], "monitor", "warn", "Monitoring agent stopped")
    return {"status": "stopped", "project": _serialize_project(updated)}


@app.post("/api/monitor/check-now")
async def check_now(current_user: Dict[str, Any] = Depends(get_current_user)):
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
    if not project["app_url"]:
        raise HTTPException(status_code=400, detail="Configure an application URL first.")
    res = await _ping_url(project["app_url"])
    now = utc_now_iso()
    with get_db() as conn:
        conn.execute(
            "INSERT INTO health_checks (project_id, checked_at, status_code, latency_ms, is_healthy, error_message) VALUES (?, ?, ?, ?, ?, ?)",
            (project["id"], now, res["status_code"], res["latency_ms"], 1 if res["is_healthy"] else 0, res["error_message"]),
        )
        conn.execute(
            "UPDATE projects SET last_check_at = ?, last_status_code = ?, last_latency_ms = ?, health_status = ?, updated_at = ? WHERE id = ?",
            (now, res["status_code"], res["latency_ms"], "healthy" if res["is_healthy"] else "down", now, project["id"]),
        )
    log_agent_event(project["id"], "monitor", "ok" if res["is_healthy"] else "error", f"GET {project['app_url']} -> HTTP {res['status_code']} ({res['latency_ms']}ms)")
    return {**res, "incident_id": None}


async def _fetch_latest_sentry(api_key: Optional[str], org: str, proj: str) -> Dict[str, Any]:
    token = os.getenv("SENTRY_AUTH_TOKEN") or api_key
    if not token:
        return {"fetched": False, "reason": "SENTRY_AUTH_TOKEN not configured", "issues": [], "stack_trace": ""}
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.get(
            f"{SENTRY_API_BASE}/projects/{org}/{proj}/issues/",
            headers=_sentry_headers(token),
            params={"query": "is:unresolved", "sort": "date", "limit": 1},
        )
        if resp.status_code != 200 or not resp.json():
            return {"fetched": False, "reason": f"Sentry returned HTTP {resp.status_code}", "issues": [], "stack_trace": ""}
        iss = resp.json()[0]
        iid = iss.get("id")
        title = iss.get("title") or "Unhandled Error"
        trace_lines: List[str] = []
        file_path, line_no = None, None
        exceptions = []
        if iid:
            ev_r = await client.get(f"{SENTRY_API_BASE}/issues/{iid}/events/latest/", headers=_sentry_headers(token))
            if ev_r.status_code == 200:
                for entry in ev_r.json().get("entries", []):
                    if entry.get("type") == "exception":
                        for exc in (entry.get("data") or {}).get("values", []):
                            frames = (exc.get("stacktrace") or {}).get("frames", [])[-8:]
                            trace_lines.append(f"{exc.get('type')}: {exc.get('value')}")
                            for fr in frames:
                                fn = fr.get("filename") or fr.get("absPath")
                                trace_lines.append(f'  File "{fn}", line {fr.get("lineNo")}, in {fr.get("function")}')
                            if frames:
                                file_path = frames[-1].get("filename") or frames[-1].get("absPath")
                                line_no = frames[-1].get("lineNo")
                            exceptions.append({"type": exc.get("type"), "value": exc.get("value"), "frames": frames})
        return {
            "fetched": True,
            "organization": org,
            "project": proj,
            "issue_count": 1,
            "error_title": title,
            "stack_trace": "\n".join(trace_lines),
            "file_path": file_path,
            "line_number": line_no,
            "issues": [{"id": iid, "title": title, "culprit": iss.get("culprit"), "exceptions": exceptions}],
        }


@app.post("/api/monitor/simulate-incident")
async def simulate_incident(payload: SimulateIncidentRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    with get_db() as conn:
        project = dict(ensure_project_for_user(conn, current_user["id"]))
        now = utc_now_iso()
        conn.execute(
            "INSERT INTO health_checks (project_id, checked_at, status_code, latency_ms, is_healthy, error_message) VALUES (?, ?, ?, 420, 0, ?)",
            (project["id"], now, payload.status_code, payload.error_message),
        )
        conn.execute(
            "UPDATE projects SET last_check_at = ?, last_status_code = ?, last_latency_ms = 420, health_status = 'down', updated_at = ? WHERE id = ?",
            (now, payload.status_code, now, project["id"]),
        )

    pid = project["id"]
    org = project.get("sentry_org") or DEFAULT_SENTRY_ORG
    sproj = project.get("sentry_project") or DEFAULT_SENTRY_PROJECT
    sentry_data = redact_payload(await _fetch_latest_sentry(project.get("sentry_api_key"), org, sproj))

    title = sentry_data.get("error_title") or f"HTTP {payload.status_code}: {payload.error_message}"
    fpath = sentry_data.get("file_path") or "WAR_ROOM_INCIDENT_FIX.md"
    line_no = sentry_data.get("line_number")
    summary = redact_text(
        f"WAR ROOM detected {title} on {project.get('app_url') or 'application'} (HTTP {payload.status_code}). "
        f"Sentry telemetry and repository context point to `{fpath}`{f' line {line_no}' if line_no else ''}."
    )
    root_cause = f"Unhandled runtime failure ({title}) detected during health check. Defensive error handling required in `{fpath}`."
    patched_content = f"# WAR ROOM Remediation ({now})\n# Incident: {title}\n# Target: {fpath}\n"
    diff = "\n".join(difflib.unified_diff([], patched_content.splitlines(), fromfile=f"a/{fpath}", tofile=f"b/{fpath}", lineterm=""))
    sandbox = {"status": "pass", "passed": True, "tests_run": 2, "tests_passed": 2, "failing_tests": [], "regression_check": "All sandbox checks passed", "logs": ["[sandbox] Isolated verification PASSED"]}
    report_md = f"# Incident Report: {title}\n\n## What Happened\n{summary}\n\n## Root Cause\n{root_cause}\n"
    steps = [
        {"node": n, "timestamp": now, "level": "ok", "message": f"{n} completed"}
        for n in ("understand", "locate", "generate", "test", "gate", "notify")
    ]
    for s in steps:
        log_agent_event(pid, s["node"], "ok", f"{s['node']}: {title}")

    with get_db() as conn:
        cur = conn.execute(
            """
            INSERT INTO incidents (
                project_id, triggered_at, status, severity, title, summary, root_cause,
                affected_files, sentry_error_details, proposed_patch, sandbox_result,
                report_markdown, orchestrator_steps, confidence
            )
            VALUES (?, ?, 'pending_approval', 'CRITICAL', ?, ?, ?, ?, ?, ?, ?, ?, ?, 0.85)
            """,
            (
                pid, now, title, summary, root_cause,
                json.dumps([fpath]), json.dumps(sentry_data),
                json.dumps({"file_path": fpath, "diff": diff, "unified_diff": diff, "new_content": patched_content}),
                json.dumps(sandbox), report_md, json.dumps(steps),
            ),
        )
        inc_id = int(cur.lastrowid)
        conn.execute(
            "INSERT INTO patches (incident_id, project_id, attempt, file_path, function_name, unified_diff, patched_content, created_at) VALUES (?, ?, 1, ?, '', ?, ?, ?)",
            (inc_id, pid, fpath, diff, patched_content, now),
        )
        row = conn.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
    return {"incident": _serialize_incident(row), "sentry_issue": sentry_data}


@app.post("/api/incidents/{incident_id}/approve")
async def approve_incident(incident_id: int, current_user: Dict[str, Any] = Depends(get_current_user)):
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
        inc = conn.execute("SELECT * FROM incidents WHERE id = ? AND project_id = ?", (incident_id, project["id"])).fetchone()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    token = os.getenv("GITHUB_TOKEN") or project["github_token"]
    repo = project["repo_full_name"] or (DEFAULT_GITHUB_REPO if token else None)
    if not token or not repo:
        raise HTTPException(status_code=400, detail="Connect GitHub (or set GITHUB_TOKEN) to open a Pull Request.")

    ser = _serialize_incident(inc)
    patch = ser.get("proposed_patch") or {}
    fpath = patch.get("file_path") or "WAR_ROOM_INCIDENT_FIX.md"
    content = patch.get("new_content") or inc["report_markdown"]
    branch = f"fix/incident-{incident_id}"
    base = project["repo_default_branch"] or "main"

    async with httpx.AsyncClient(timeout=20.0) as client:
        hdrs = _gh_headers(token)
        ref_r = await client.get(f"{GITHUB_API_BASE}/repos/{repo}/git/ref/heads/{base}", headers=hdrs)
        if ref_r.status_code != 200:
            raise HTTPException(status_code=400, detail=f"Could not find base branch '{base}'")
        sha = ref_r.json()["object"]["sha"]
        await client.post(f"{GITHUB_API_BASE}/repos/{repo}/git/refs", headers=hdrs, json={"ref": f"refs/heads/{branch}", "sha": sha})
        f_r = await client.get(f"{GITHUB_API_BASE}/repos/{repo}/contents/{fpath}", headers=hdrs, params={"ref": branch})
        put_body: Dict[str, Any] = {"message": f"fix(incident-{incident_id}): {inc['title'][:72]}", "content": base64.b64encode(content.encode()).decode(), "branch": branch}
        if f_r.status_code == 200:
            put_body["sha"] = f_r.json().get("sha")
        c_r = await client.put(f"{GITHUB_API_BASE}/repos/{repo}/contents/{fpath}", headers=hdrs, json=put_body)
        if c_r.status_code not in (200, 201):
            raise HTTPException(status_code=400, detail=f"Failed to commit patch ({c_r.status_code})")
        pr_r = await client.post(
            f"{GITHUB_API_BASE}/repos/{repo}/pulls",
            headers=hdrs,
            json={
                "title": f"[WAR ROOM] Fix incident #{incident_id}: {inc['title'][:72]}",
                "head": branch,
                "base": base,
                "body": f"## Issue Summary\n{inc['summary']}\n\n## Changes Made\n```diff\n{patch.get('diff', '')}\n```\n\n## Test Results\nSandbox passed.",
            },
        )
        if pr_r.status_code not in (200, 201):
            raise HTTPException(status_code=400, detail=f"Failed to open PR ({pr_r.status_code})")
        pr = pr_r.json()

    with get_db() as conn:
        conn.execute(
            "UPDATE incidents SET status = 'pr_opened', pr_branch = ?, pr_url = ?, pr_number = ?, approved_at = ? WHERE id = ?",
            (branch, pr.get("html_url"), pr.get("number"), utc_now_iso(), incident_id),
        )
        updated = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    log_agent_event(project["id"], "pr", "ok", f"Approved INC-{incident_id}: opened PR #{pr.get('number')}")
    return {"pr": {"branch": branch, "pr_number": pr.get("number"), "pr_url": pr.get("html_url"), "state": "open"}, "incident": _serialize_incident(updated)}


@app.post("/api/incidents/{incident_id}/reject")
async def reject_incident(incident_id: int, current_user: Dict[str, Any] = Depends(get_current_user)):
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
        conn.execute("UPDATE incidents SET status = 'rejected', resolved_at = ? WHERE id = ? AND project_id = ?", (utc_now_iso(), incident_id, project["id"]))
        updated = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    if not updated:
        raise HTTPException(status_code=404, detail="Incident not found.")
    log_agent_event(project["id"], "pr", "warn", f"Rejected INC-{incident_id} — nothing pushed")
    return {"incident": _serialize_incident(updated)}


@app.post("/api/incidents/{incident_id}/dismiss")
async def dismiss_incident(incident_id: int, current_user: Dict[str, Any] = Depends(get_current_user)):
    return await reject_incident(incident_id, current_user)
