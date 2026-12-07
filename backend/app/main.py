"""WAR ROOM FastAPI application entry point and REST API routes."""

from contextlib import asynccontextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import time
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status


def _load_dotenv_files() -> None:
    """Load root .env and backend/.env into os.environ (without overwriting existing env vars)."""
    backend_dir = Path(__file__).resolve().parent.parent
    for env_path in (backend_dir / ".env", backend_dir.parent / ".env"):
        if not env_path.is_file():
            continue
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and val:
                os.environ.setdefault(key, val)


_load_dotenv_files()
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse

from .auth import (
    create_access_token,
    get_current_user,
    hash_password,
    verify_approval_token,
    verify_password,
)
from .database import ensure_project_for_user, get_db, init_db, log_agent_event, utc_now_iso
from .schemas import (
    AppUrlVerifyRequest,
    GitHubConnectRequest,
    GitHubSelectRepoRequest,
    LoginRequest,
    PasswordChangeWithOtpRequest,
    ProfileUpdateRequest,
    SentryValidateRequest,
    SignupRequest,
    SimulateIncidentRequest,
)
from .services import github_service, sentry_service
from .services.monitor_service import (
    DEFAULT_MONITOR_INTERVAL_SECONDS,
    monitor_manager,
    verify_application_url,
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    await monitor_manager.resume_active_monitors()
    yield
    await monitor_manager.stop_all()


app = FastAPI(title="WAR ROOM API", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _serialize_project(row) -> Dict[str, Any]:
    d = dict(row)
    return {
        "id": d["id"],
        "github_connected": bool(d["github_token"]),
        "github_username": d["github_username"],
        "repo_full_name": d["repo_full_name"],
        "repo_default_branch": d["repo_default_branch"] or "main",
        "recovery_branch": d.get("recovery_branch"),
        "sentry_configured": bool(d["sentry_api_key"] and d["sentry_verified"]),
        "sentry_verified": bool(d["sentry_verified"]),
        "sentry_org": d["sentry_org"],
        "sentry_project": d["sentry_project"],
        "app_url": d["app_url"],
        "url_verified": bool(d["url_verified"]),
        "monitoring_active": bool(d["monitoring_active"]) and monitor_manager.is_running(d["id"]),
        "monitor_interval_seconds": d["monitor_interval_seconds"] or DEFAULT_MONITOR_INTERVAL_SECONDS,
        "last_check_at": d["last_check_at"],
        "last_status_code": d["last_status_code"],
        "last_latency_ms": d["last_latency_ms"],
        "health_status": d["health_status"] or "unknown",
        "setup_complete": bool(
            d["github_token"]
            and d["repo_full_name"]
            and d["sentry_verified"]
            and d["url_verified"]
        ),
    }


def _serialize_incident(row) -> Dict[str, Any]:
    d = dict(row)
    proposed_patch = json.loads(d["proposed_patch"] or "{}")
    # Load latest unified diff from the `patches` table so the Patch Diff panel always reflects it
    with get_db() as conn:
        latest_patch = conn.execute(
            """
            SELECT id, attempt, file_path, function_name, unified_diff, patched_content, created_at
            FROM patches
            WHERE incident_id = ?
            ORDER BY id DESC
            LIMIT 1
            """,
            (d["id"],),
        ).fetchone()
    if latest_patch:
        proposed_patch = {
            **proposed_patch,
            "patch_id": latest_patch["id"],
            "attempt": latest_patch["attempt"],
            "file_path": latest_patch["file_path"],
            "function_name": latest_patch["function_name"],
            "diff": latest_patch["unified_diff"],
            "unified_diff": latest_patch["unified_diff"],
            "new_content": latest_patch["patched_content"] or proposed_patch.get("new_content", ""),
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
# Health & Auth
# ---------------------------------------------------------------------------


@app.get("/api/health")
async def api_health() -> Dict[str, str]:
    return {"status": "ok", "service": "WAR ROOM API"}


@app.post("/api/auth/signup")
async def signup(payload: SignupRequest) -> Dict[str, Any]:
    email = payload.email.strip().lower()
    name = payload.name.strip()
    now = utc_now_iso()

    with get_db() as conn:
        existing = conn.execute(
            "SELECT id FROM users WHERE email = ?", (email,)
        ).fetchone()
        if existing:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An account with this email already exists.",
            )
        cur = conn.execute(
            """
            INSERT INTO users (name, email, password_hash, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (name, email, hash_password(payload.password), now),
        )
        user_id = int(cur.lastrowid)
        project = ensure_project_for_user(conn, user_id)

    token = create_access_token(user_id, email)
    return {
        "token": token,
        "user": {"id": user_id, "name": name, "email": email, "created_at": now},
        "project": _serialize_project(project),
    }


@app.post("/api/auth/login")
async def login(payload: LoginRequest) -> Dict[str, Any]:
    email = payload.email.strip().lower()
    with get_db() as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE email = ?", (email,)
        ).fetchone()
        if not user or not verify_password(payload.password, user["password_hash"]):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password.",
            )
        project = ensure_project_for_user(conn, user["id"])

    token = create_access_token(user["id"], user["email"])
    return {
        "token": token,
        "user": {
            "id": user["id"],
            "name": user["name"],
            "email": user["email"],
            "created_at": user["created_at"],
        },
        "project": _serialize_project(project),
    }


@app.get("/api/auth/me")
async def me(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
    return {"user": current_user, "project": _serialize_project(project)}


@app.put("/api/auth/profile")
async def update_profile(
    payload: ProfileUpdateRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    new_name = payload.name.strip()
    with get_db() as conn:
        conn.execute("UPDATE users SET name = ? WHERE id = ?", (new_name, current_user["id"]))
        user = conn.execute(
            "SELECT id, name, email, created_at FROM users WHERE id = ?", (current_user["id"],)
        ).fetchone()
    return {"user": dict(user)}


@app.post("/api/auth/request-password-otp")
async def request_password_otp(
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    """Generate a 6-digit OTP (10-min expiry) and email it to the owner for password change consent."""
    otp_code = str(secrets.randbelow(900000) + 100000)
    otp_hash = hashlib.sha256(otp_code.encode("utf-8")).hexdigest()
    expires_at = int(time.time()) + 600  # 10 minutes

    with get_db() as conn:
        conn.execute("UPDATE password_otps SET used = 1 WHERE user_id = ? AND used = 0", (current_user["id"],))
        conn.execute(
            "INSERT INTO password_otps (user_id, otp_hash, expires_at, used, created_at) VALUES (?, ?, ?, 0, ?)",
            (current_user["id"], otp_hash, expires_at, utc_now_iso()),
        )

    from pipeline import notifier

    subject = "[WAR ROOM] Password Change OTP Verification"
    plain_body = (
        f"Hello {current_user['name']},\n\n"
        f"Your 6-digit OTP to change your WAR ROOM password is: {otp_code}\n\n"
        f"This code expires in 10 minutes. If you did not request this, ignore this email."
    )
    html_body = (
        f"<div style='font-family:monospace;background:#0d1117;color:#e6edf3;padding:20px;border:1px solid #30363d;'>"
        f"<h3>WAR ROOM — Password Change Verification</h3>"
        f"<p>Your 6-digit OTP code:</p>"
        f"<div style='font-size:28px;font-weight:700;letter-spacing:6px;padding:12px 16px;background:#161b22;display:inline-block;border:1px solid #30363d;'>{otp_code}</div>"
        f"<p style='color:#8b949e;margin-top:14px;'>Expires in 10 minutes.</p>"
        f"</div>"
    )
    if notifier._load_env_var("GMAIL_USER") and notifier._load_env_var("GMAIL_APP_PASSWORD"):
        email_res = notifier.send_gmail_email(current_user["email"], subject, plain_body, html_body)
    elif notifier._load_env_var("SENDGRID_API_KEY"):
        email_res = notifier.send_sendgrid_email(current_user["email"], subject, plain_body, html_body)
    else:
        raise HTTPException(
            status_code=400,
            detail="Email service not configured. Add GMAIL_USER and GMAIL_APP_PASSWORD to .env to send OTP emails.",
        )

    if not email_res.get("sent"):
        raise HTTPException(status_code=502, detail=f"Failed to send OTP email: {email_res.get('reason')}")

    return {"sent": True, "to": current_user["email"], "expires_in_seconds": 600}


@app.post("/api/auth/change-password")
async def change_password_with_otp(
    payload: PasswordChangeWithOtpRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    """Verify the 6-digit email OTP and update the owner's password."""
    otp_hash = hashlib.sha256(payload.otp.strip().encode("utf-8")).hexdigest()
    now_ts = int(time.time())

    with get_db() as conn:
        row = conn.execute(
            """
            SELECT id, otp_hash, expires_at
            FROM password_otps
            WHERE user_id = ? AND used = 0
            ORDER BY id DESC
            LIMIT 1
            """,
            (current_user["id"],),
        ).fetchone()
        if not row or row["expires_at"] < now_ts or not hmac.compare_digest(row["otp_hash"], otp_hash):
            raise HTTPException(status_code=400, detail="Invalid or expired OTP code.")
        conn.execute("UPDATE password_otps SET used = 1 WHERE id = ?", (row["id"],))
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (hash_password(payload.new_password), current_user["id"]),
        )

    return {"updated": True, "message": "Password updated successfully."}


# ---------------------------------------------------------------------------
# Step 2: GitHub Connection & Repository Code Access
# ---------------------------------------------------------------------------


@app.post("/api/github/connect")
async def connect_github(
    payload: GitHubConnectRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    try:
        gh_user = await github_service.validate_github_token(payload.github_token.strip())
        repos = await github_service.list_repositories(payload.github_token.strip())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Could not reach GitHub API: {exc}")

    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
        conn.execute(
            """
            UPDATE projects
            SET github_token = ?, github_username = ?, updated_at = ?
            WHERE id = ?
            """,
            (payload.github_token.strip(), gh_user["username"], utc_now_iso(), project["id"]),
        )
        updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project["id"],)).fetchone()

    return {
        "github_user": gh_user,
        "repositories": repos,
        "project": _serialize_project(updated),
    }


@app.get("/api/github/repos")
async def get_github_repos(
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
    if not project["github_token"]:
        raise HTTPException(status_code=400, detail="GitHub is not connected yet.")
    try:
        repos = await github_service.list_repositories(project["github_token"])
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    return {"repositories": repos}


@app.post("/api/github/select-repo")
async def select_github_repo(
    payload: GitHubSelectRepoRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
        if not project["github_token"]:
            raise HTTPException(status_code=400, detail="Connect GitHub before selecting a repository.")
        token = project["github_token"]

    branch = payload.default_branch or "main"
    try:
        tree = await github_service.get_repo_tree(token, payload.repo_full_name, branch)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    with get_db() as conn:
        conn.execute(
            """
            UPDATE projects
            SET repo_full_name = ?, repo_default_branch = ?, updated_at = ?
            WHERE id = ?
            """,
            (payload.repo_full_name, branch, utc_now_iso(), project["id"]),
        )
        updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project["id"],)).fetchone()

    return {
        "project": _serialize_project(updated),
        "file_count": len(tree),
        "files": tree,
    }


@app.get("/api/github/tree")
async def get_repo_tree(
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
    if not project["github_token"] or not project["repo_full_name"]:
        raise HTTPException(status_code=400, detail="No GitHub repository selected.")
    try:
        files = await github_service.get_repo_tree(
            project["github_token"],
            project["repo_full_name"],
            project["repo_default_branch"] or "main",
        )
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    return {
        "repo_full_name": project["repo_full_name"],
        "branch": project["repo_default_branch"] or "main",
        "files": files,
    }


@app.get("/api/github/file")
async def read_repo_file(
    path: str = Query(..., min_length=1),
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
    if not project["github_token"] or not project["repo_full_name"]:
        raise HTTPException(status_code=400, detail="No GitHub repository selected.")
    try:
        file_data = await github_service.get_file_content(
            project["github_token"],
            project["repo_full_name"],
            path,
            ref=project["repo_default_branch"] or "main",
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return file_data


# ---------------------------------------------------------------------------
# Step 3: Sentry API Key Configuration & Validation
# ---------------------------------------------------------------------------


@app.post("/api/sentry/configure")
async def configure_sentry(
    payload: SentryValidateRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    try:
        validation = await sentry_service.validate_sentry_api_key(payload.sentry_api_key)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Could not connect to Sentry API: {exc}")

    projects_list = validation.get("projects") or []
    org_slug = payload.sentry_org
    proj_slug = payload.sentry_project
    if not org_slug and projects_list:
        org_slug = projects_list[0].get("organization_slug")
    if not proj_slug and projects_list:
        proj_slug = projects_list[0].get("slug")

    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
        conn.execute(
            """
            UPDATE projects
            SET sentry_api_key = ?,
                sentry_org = ?,
                sentry_project = ?,
                sentry_verified = 1,
                updated_at = ?
            WHERE id = ?
            """,
            (payload.sentry_api_key.strip(), org_slug, proj_slug, utc_now_iso(), project["id"]),
        )
        updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project["id"],)).fetchone()

    return {
        "valid": True,
        "organizations": validation["organizations"],
        "sentry_projects": projects_list,
        "project": _serialize_project(updated),
    }


@app.get("/api/sentry/projects")
async def list_saved_sentry_projects(
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    """List Sentry projects using the already-saved Sentry API key (no need to re-enter token)."""
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
    token = project["sentry_api_key"] or sentry_service.get_sentry_auth_token()
    if not token:
        return {"sentry_projects": []}
    try:
        validation = await sentry_service.validate_sentry_api_key(token)
        return {"sentry_projects": validation.get("projects") or []}
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc))


@app.post("/api/sentry/select-project")
async def select_sentry_project(
    payload: Dict[str, str],
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    """Save the chosen Sentry organization & project slug (e.g. balance-6w / clash) immediately."""
    org_slug = (payload.get("sentry_org") or "").strip()
    proj_slug = (payload.get("sentry_project") or "").strip()
    if not org_slug or not proj_slug:
        raise HTTPException(status_code=400, detail="Both sentry_org and sentry_project are required.")
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
        conn.execute(
            """
            UPDATE projects
            SET sentry_org = ?, sentry_project = ?, last_sentry_issue_id = NULL, updated_at = ?
            WHERE id = ?
            """,
            (org_slug, proj_slug, utc_now_iso(), project["id"]),
        )
        updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project["id"],)).fetchone()
    return {"project": _serialize_project(updated)}


# ---------------------------------------------------------------------------
# Step 4: Application URL Verification
# ---------------------------------------------------------------------------


@app.post("/api/app/verify-url")
async def verify_app_url(
    payload: AppUrlVerifyRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    result = await verify_application_url(payload.app_url)
    if not result["reachable"]:
        raise HTTPException(
            status_code=400,
            detail=f"Could not reach {result['url']}: {result['error_message']}",
        )

    now = utc_now_iso()
    health_status = "healthy" if result["is_healthy"] else "degraded"
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
        conn.execute(
            """
            UPDATE projects
            SET app_url = ?,
                url_verified = 1,
                last_check_at = ?,
                last_status_code = ?,
                last_latency_ms = ?,
                health_status = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                result["url"],
                now,
                result["status_code"],
                result["latency_ms"],
                health_status,
                now,
                project["id"],
            ),
        )
        conn.execute(
            """
            INSERT INTO health_checks (project_id, checked_at, status_code, latency_ms, is_healthy, error_message)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                project["id"],
                now,
                result["status_code"],
                result["latency_ms"],
                1 if result["is_healthy"] else 0,
                result["error_message"],
            ),
        )
        updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project["id"],)).fetchone()

    return {"verification": result, "project": _serialize_project(updated)}


# ---------------------------------------------------------------------------
# Step 5 & 6: Dashboard State, 5-Min Agent Monitoring, & Incident Analysis
# ---------------------------------------------------------------------------


@app.get("/api/dashboard")
async def get_dashboard(
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
        checks = conn.execute(
            """
            SELECT id, checked_at, status_code, latency_ms, is_healthy, error_message
            FROM health_checks
            WHERE project_id = ?
            ORDER BY checked_at DESC
            LIMIT 30
            """,
            (project["id"],),
        ).fetchall()
        incidents = conn.execute(
            """
            SELECT * FROM incidents
            WHERE project_id = ?
            ORDER BY triggered_at DESC
            LIMIT 25
            """,
            (project["id"],),
        ).fetchall()
        events = conn.execute(
            """
            SELECT id, created_at, level, stage, message
            FROM agent_events
            WHERE project_id = ? AND archived = 0
            ORDER BY id DESC
            LIMIT 60
            """,
            (project["id"],),
        ).fetchall()
        archived_count = conn.execute(
            "SELECT COUNT(*) FROM agent_events WHERE project_id = ? AND archived = 1",
            (project["id"],),
        ).fetchone()[0]
        stats_row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_checks,
                SUM(CASE WHEN is_healthy = 1 THEN 1 ELSE 0 END) AS healthy_checks,
                AVG(latency_ms) AS avg_latency_ms
            FROM health_checks
            WHERE project_id = ?
            """,
            (project["id"],),
        ).fetchone()

    total_checks = stats_row["total_checks"] or 0
    healthy_checks = stats_row["healthy_checks"] or 0
    uptime_pct = round((healthy_checks / total_checks) * 100, 2) if total_checks else None

    return {
        "project": _serialize_project(project),
        "metrics": {
            "total_checks": total_checks,
            "healthy_checks": healthy_checks,
            "uptime_percentage": uptime_pct,
            "avg_latency_ms": round(stats_row["avg_latency_ms"]) if stats_row["avg_latency_ms"] is not None else None,
        },
        "health_checks": [dict(c) for c in checks],
        "incidents": [_serialize_incident(i) for i in incidents],
        "agent_events": [dict(e) for e in reversed(events)],
        "archived_events_count": archived_count,
    }


@app.post("/api/agent/events/clear")
async def clear_and_archive_agent_events(
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    """Move all current live agent feed logs into the archive area."""
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
        cur = conn.execute(
            "UPDATE agent_events SET archived = 1 WHERE project_id = ? AND archived = 0",
            (project["id"],),
        )
        archived_now = cur.rowcount
    return {"archived_count": archived_now}


@app.get("/api/agent/events/archived")
async def get_archived_agent_events(
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    """Return past cleared agent logs stored in the archive."""
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
        rows = conn.execute(
            """
            SELECT id, created_at, level, stage, message
            FROM agent_events
            WHERE project_id = ? AND archived = 1
            ORDER BY id DESC
            LIMIT 250
            """,
            (project["id"],),
        ).fetchall()
    return {"archived_events": [dict(r) for r in rows]}


@app.post("/api/monitor/start")
async def start_monitoring(
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
    if not project["app_url"]:
        raise HTTPException(status_code=400, detail="Configure and verify an application URL first.")

    await monitor_manager.start(project["id"], DEFAULT_MONITOR_INTERVAL_SECONDS)
    with get_db() as conn:
        updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project["id"],)).fetchone()
    return {
        "status": "started",
        "interval_seconds": DEFAULT_MONITOR_INTERVAL_SECONDS,
        "project": _serialize_project(updated),
    }


@app.post("/api/monitor/stop")
async def stop_monitoring(
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
    await monitor_manager.stop(project["id"])
    with get_db() as conn:
        updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project["id"],)).fetchone()
    return {"status": "stopped", "project": _serialize_project(updated)}


@app.post("/api/monitor/check-now")
async def run_check_now(
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
    if not project["app_url"]:
        raise HTTPException(status_code=400, detail="Configure an application URL first.")
    result = await monitor_manager.run_single_check(project["id"])
    return result


@app.post("/api/monitor/simulate-incident")
async def simulate_incident(
    payload: SimulateIncidentRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    """Simulate a monitoring failure to run the full Sentry -> Codebase -> Python Analyzer pipeline."""
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
        checked_at = utc_now_iso()
        conn.execute(
            """
            INSERT INTO health_checks (project_id, checked_at, status_code, latency_ms, is_healthy, error_message)
            VALUES (?, ?, ?, ?, 0, ?)
            """,
            (project["id"], checked_at, payload.status_code, 842, payload.error_message),
        )
        conn.execute(
            """
            UPDATE projects
            SET last_check_at = ?, last_status_code = ?, last_latency_ms = ?, health_status = 'down', updated_at = ?
            WHERE id = ?
            """,
            (checked_at, payload.status_code, 842, checked_at, project["id"]),
        )
        project_dict = dict(project)

    incident_id = await monitor_manager.trigger_incident_analysis(
        project=project_dict,
        health_check={
            "checked_at": checked_at,
            "status_code": payload.status_code,
            "latency_ms": 842,
            "error_message": payload.error_message,
        },
    )

    with get_db() as conn:
        incident = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    serialized = _serialize_incident(incident)
    sentry_details = serialized.get("sentry_error_details") or {}
    return {
        "incident": serialized,
        "sentry_issue": {
            "error_title": sentry_details.get("error_title"),
            "stack_trace": sentry_details.get("stack_trace", ""),
            "file_path": sentry_details.get("file_path"),
            "line_number": sentry_details.get("line_number"),
            "organization": sentry_details.get("organization"),
            "project": sentry_details.get("project"),
            "fetched": sentry_details.get("fetched", False),
            "reason": sentry_details.get("reason"),
        },
    }


@app.get("/api/sentry/latest-issue")
async def get_latest_sentry_issue(
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    """Fetch the latest unresolved Sentry issue using SENTRY_AUTH_TOKEN (org balance-6w, project clash_ofcommits)."""
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
    result = await sentry_service.fetch_latest_unresolved_issue(
        api_key=project["sentry_api_key"],
        org_slug=project["sentry_org"] or sentry_service.DEFAULT_SENTRY_ORG,
        project_slug=project["sentry_project"] or sentry_service.DEFAULT_SENTRY_PROJECT,
    )
    return {
        "fetched": result.get("fetched", False),
        "reason": result.get("reason"),
        "organization": result.get("organization"),
        "project": result.get("project"),
        "error_title": result.get("error_title"),
        "stack_trace": result.get("stack_trace", ""),
        "file_path": result.get("file_path"),
        "line_number": result.get("line_number"),
        "permalink": result.get("permalink"),
    }


# ---------------------------------------------------------------------------
# Developer Approval -> Create Branch, Commit Patch, Open Pull Request
# ---------------------------------------------------------------------------


@app.get("/api/incidents")
async def list_incidents(
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, List[Dict[str, Any]]]:
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
        rows = conn.execute(
            "SELECT * FROM incidents WHERE project_id = ? ORDER BY triggered_at DESC",
            (project["id"],),
        ).fetchall()
    return {"incidents": [_serialize_incident(r) for r in rows]}


@app.get("/api/incidents/{incident_id}/patches")
async def list_incident_patches(
    incident_id: int,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, List[Dict[str, Any]]]:
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
        rows = conn.execute(
            """
            SELECT id, incident_id, attempt, file_path, function_name, unified_diff, created_at
            FROM patches
            WHERE incident_id = ? AND project_id = ?
            ORDER BY id DESC
            """,
            (incident_id, project["id"]),
        ).fetchall()
    return {"patches": [dict(r) for r in rows]}


def _resolve_recovery_branch(project: Dict[str, Any], repo_full_name: str) -> str:
    """Return one persistent recovery branch per application, creating & saving its name once."""
    if project.get("recovery_branch"):
        return str(project["recovery_branch"])
    repo_slug = re.sub(r"[^a-z0-9]+", "-", repo_full_name.split("/")[-1].lower()).strip("-")[:32] or "app"
    branch_name = f"war-room/recovery-{repo_slug}"
    with get_db() as conn:
        conn.execute(
            "UPDATE projects SET recovery_branch = ?, updated_at = ? WHERE id = ?",
            (branch_name, utc_now_iso(), project["id"]),
        )
    return branch_name


async def _execute_approve_incident(
    incident_id: int,
    project: Dict[str, Any],
    user_email: Optional[str] = None,
    approved_via: str = "dashboard",
) -> Dict[str, Any]:
    with get_db() as conn:
        incident = conn.execute(
            "SELECT * FROM incidents WHERE id = ? AND project_id = ?",
            (incident_id, project["id"]),
        ).fetchone()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found.")

    from agents.locator import DEFAULT_GITHUB_REPO, get_github_token

    github_token = get_github_token() or project.get("github_token")
    repo_full_name = project.get("repo_full_name") or (DEFAULT_GITHUB_REPO if github_token else None)
    if not github_token or not repo_full_name:
        raise HTTPException(
            status_code=400,
            detail="Set GITHUB_TOKEN (or connect a GitHub repository) to commit to the recovery branch and open a Pull Request.",
        )

    serialized_before = _serialize_incident(incident)
    patch = serialized_before.get("proposed_patch") or {}
    sandbox_res = serialized_before.get("sandbox_result") or {}
    file_path = patch.get("file_path") or "WAR_ROOM_INCIDENT_FIX.md"
    unified_diff = patch.get("unified_diff") or patch.get("diff") or ""
    new_content = patch.get("new_content") or unified_diff or incident["report_markdown"]

    # Maintain one persistent recovery branch per application across all approved fixes
    branch_name = _resolve_recovery_branch(project, repo_full_name)
    commit_msg = f"fix(incident-{incident_id}): {incident['title'][:72]}"
    pr_title = f"[WAR ROOM] Recovery fixes for {repo_full_name.split('/')[-1]} (latest: INC-{incident_id})"

    fn_info = f" (`{patch['function_name']}()`)" if patch.get("function_name") else ""
    test_status = (sandbox_res.get("status") or ("pass" if sandbox_res.get("passed") else "fail")).upper()
    tests_passed = sandbox_res.get("tests_passed", 0)
    tests_run = sandbox_res.get("tests_run", 0)
    regression = sandbox_res.get("regression_check") or "No regressions reported"
    failing_tests = sandbox_res.get("failing_tests") or []
    failing_line = f"- **Failing Tests:** {', '.join(failing_tests)}\n" if failing_tests else ""

    pr_body = (
        f"## Issue Summary\n"
        f"- **Incident:** INC-{incident_id} (`{incident['severity']}`)\n"
        f"- **Title:** {incident['title']}\n"
        f"- **Summary:** {incident['summary']}\n"
        f"- **Root Cause:** {incident['root_cause']}\n\n"
        f"## Changes Made\n"
        f"- **File:** `{file_path}`{fn_info}\n"
        f"- **Recovery Branch:** `{branch_name}`\n\n"
        f"```diff\n{unified_diff or '# Patch content committed'}\n```\n\n"
        f"## Test Results\n"
        f"- **Status:** `{test_status}` ({tests_passed}/{tests_run} passed)\n"
        f"- **Regression Check:** {regression}\n"
        f"{failing_line}"
        f"\n---\n*Approved via {approved_via} and pushed to persistent recovery branch by WAR ROOM.*"
    )

    try:
        pr_info = await github_service.create_fix_branch_and_pr(
            token=github_token,
            repo_full_name=repo_full_name,
            base_branch=project.get("repo_default_branch") or "main",
            new_branch=branch_name,
            file_path=file_path,
            new_content=new_content,
            commit_message=commit_msg,
            pr_title=pr_title,
            pr_body=pr_body,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"GitHub PR creation failed: {exc}")

    now = utc_now_iso()
    with get_db() as conn:
        conn.execute(
            """
            UPDATE incidents
            SET status = 'pr_opened',
                pr_branch = ?,
                pr_url = ?,
                pr_number = ?,
                approved_at = ?
            WHERE id = ?
            """,
            (pr_info["branch"], pr_info["pr_url"], pr_info["pr_number"], now, incident_id),
        )
        updated = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()

    pr_verb = "updated" if pr_info.get("pr_updated") else "opened"
    log_agent_event(
        project["id"],
        "pr",
        "ok",
        f"Approved INC-{incident_id} ({approved_via}): committed to {pr_info['branch']} & {pr_verb} PR #{pr_info['pr_number']}",
    )

    # Mark the linked Sentry issue as resolved (non-blocking)
    sentry_details = serialized_before.get("sentry_error_details") or {}
    sentry_issue_id = sentry_details.get("issue_id")
    if not sentry_issue_id:
        issues_list = sentry_details.get("issues") or []
        if issues_list and isinstance(issues_list[0], dict):
            sentry_issue_id = issues_list[0].get("id")
    sentry_resolution: Optional[Dict[str, Any]] = None
    if sentry_issue_id:
        sentry_resolution = await sentry_service.resolve_sentry_issue(
            issue_id=str(sentry_issue_id),
            api_key=project.get("sentry_api_key"),
        )
        if sentry_resolution.get("resolved"):
            log_agent_event(
                project["id"],
                "sentry",
                "ok",
                f"Marked Sentry issue #{sentry_resolution['issue_id']} as resolved",
            )
        else:
            log_agent_event(
                project["id"],
                "sentry",
                "warn",
                f"Could not mark Sentry issue #{sentry_issue_id} resolved: {sentry_resolution.get('reason')}",
            )

    from pipeline import notifier

    notifier.notify_incident(
        project_id=project["id"],
        incident_id=incident_id,
        event_type="pr_opened",
        title=incident["title"],
        summary=incident["summary"],
        pr_url=pr_info["pr_url"],
        to_email=user_email,
        severity=incident["severity"],
    )
    return {
        "pr": pr_info,
        "incident": _serialize_incident(updated),
        "sentry_resolution": sentry_resolution,
    }


@app.post("/api/incidents/{incident_id}/approve")
async def approve_incident_fix(
    incident_id: int,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    """Approve an incident fix: commit to the app's persistent recovery branch and create or update the PR."""
    with get_db() as conn:
        project = dict(ensure_project_for_user(conn, current_user["id"]))
    return await _execute_approve_incident(
        incident_id=incident_id,
        project=project,
        user_email=current_user["email"],
        approved_via="dashboard",
    )


@app.get("/api/incidents/{incident_id}/email-decision", response_class=HTMLResponse)
async def email_incident_decision(
    incident_id: int,
    token: str = Query(..., min_length=10),
) -> HTMLResponse:
    """One-click signed email Approve/Reject handler triggered from SendGrid notification emails."""
    payload = verify_approval_token(token)
    if not payload or int(payload.get("incident_id", -1)) != incident_id:
        raise HTTPException(status_code=401, detail="Invalid or expired email approval token.")

    user_id = int(payload["user_id"])
    action = payload["action"]

    with get_db() as conn:
        user_row = conn.execute("SELECT id, email FROM users WHERE id = ?", (user_id,)).fetchone()
        if not user_row:
            raise HTTPException(status_code=404, detail="User not found.")
        project = dict(ensure_project_for_user(conn, user_id))
        incident = conn.execute(
            "SELECT * FROM incidents WHERE id = ? AND project_id = ?",
            (incident_id, project["id"]),
        ).fetchone()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found.")

    if action == "reject":
        with get_db() as conn:
            conn.execute(
                "UPDATE incidents SET status = 'rejected', resolved_at = ? WHERE id = ?",
                (utc_now_iso(), incident_id),
            )
        log_agent_event(
            project["id"],
            "pr",
            "warn",
            f"Rejected INC-{incident_id} via email — nothing pushed to GitHub",
        )
        return HTMLResponse(
            f"<html><body style='background:#0d1117;color:#e6edf3;font-family:monospace;padding:32px;'>"
            f"<h2>WAR ROOM — Incident INC-{incident_id} Rejected</h2>"
            f"<p>No branch or commit was pushed to GitHub.</p>"
            f"</body></html>"
        )

    result = await _execute_approve_incident(
        incident_id=incident_id,
        project=project,
        user_email=user_row["email"],
        approved_via="email",
    )
    pr = result["pr"]
    return HTMLResponse(
        f"<html><body style='background:#0d1117;color:#e6edf3;font-family:monospace;padding:32px;'>"
        f"<h2 style='color:#3fb950;'>WAR ROOM — Incident INC-{incident_id} Approved</h2>"
        f"<p>Committed to persistent recovery branch <code>{pr['branch']}</code>.</p>"
        f"<p>Pull Request #{pr['pr_number']}: <a style='color:#58a6ff;' href='{pr['pr_url']}'>{pr['pr_url']}</a></p>"
        f"</body></html>"
    )


@app.post("/api/incidents/{incident_id}/reject")
async def reject_incident_fix(
    incident_id: int,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    """Reject an incident fix: marks the incident rejected and pushes nothing to GitHub."""
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
        row = conn.execute(
            "SELECT id FROM incidents WHERE id = ? AND project_id = ?",
            (incident_id, project["id"]),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Incident not found.")
        conn.execute(
            "UPDATE incidents SET status = 'rejected', resolved_at = ? WHERE id = ?",
            (utc_now_iso(), incident_id),
        )
        updated = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()

    log_agent_event(
        project["id"],
        "pr",
        "warn",
        f"Rejected INC-{incident_id} — marked rejected, nothing pushed to GitHub",
    )
    return {"incident": _serialize_incident(updated)}


@app.post("/api/incidents/{incident_id}/dismiss")
async def dismiss_incident(
    incident_id: int,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
        row = conn.execute(
            "SELECT id FROM incidents WHERE id = ? AND project_id = ?",
            (incident_id, project["id"]),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Incident not found.")
        conn.execute(
            "UPDATE incidents SET status = 'dismissed', resolved_at = ? WHERE id = ?",
            (utc_now_iso(), incident_id),
        )
        updated = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    return {"incident": _serialize_incident(updated)}


# ---------------------------------------------------------------------------
# GitHub Webhooks (pull_request & deployment_status)
# ---------------------------------------------------------------------------


def _verify_github_webhook_signature(raw_body: bytes, signature_header: Optional[str]) -> None:
    secret = os.getenv("GITHUB_WEBHOOK_SECRET")
    if not secret:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="GITHUB_WEBHOOK_SECRET is not configured on the server.",
        )
    if not signature_header or not signature_header.startswith("sha256="):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or malformed X-Hub-Signature-256 header.",
        )
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature_header.strip()):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid GitHub webhook signature.",
        )


def _find_incident_for_webhook(
    conn,
    pr_number: Optional[int] = None,
    branch_ref: Optional[str] = None,
    repo_full_name: Optional[str] = None,
):
    if pr_number is not None:
        row = conn.execute(
            "SELECT * FROM incidents WHERE pr_number = ? ORDER BY id DESC LIMIT 1",
            (pr_number,),
        ).fetchone()
        if row:
            return row

    if branch_ref:
        clean_ref = branch_ref.replace("refs/heads/", "")
        row = conn.execute(
            "SELECT * FROM incidents WHERE pr_branch = ? ORDER BY id DESC LIMIT 1",
            (clean_ref,),
        ).fetchone()
        if row:
            return row
        m = re.match(r"^fix/incident-(\d+)$", clean_ref)
        if m:
            row = conn.execute(
                "SELECT * FROM incidents WHERE id = ?", (int(m.group(1)),)
            ).fetchone()
            if row:
                return row

    if repo_full_name:
        row = conn.execute(
            """
            SELECT i.*
            FROM incidents i
            JOIN projects p ON p.id = i.project_id
            WHERE p.repo_full_name = ? AND i.status IN ('pr_opened', 'pr_merged', 'pending_approval')
            ORDER BY i.id DESC
            LIMIT 1
            """,
            (repo_full_name,),
        ).fetchone()
        if row:
            return row

    return conn.execute(
        "SELECT * FROM incidents WHERE status IN ('pr_opened', 'pr_merged') ORDER BY id DESC LIMIT 1"
    ).fetchone()


@app.post("/webhooks/github")
async def github_webhook(
    request: Request,
    x_github_event: Optional[str] = Header(default=None, alias="X-GitHub-Event"),
    x_hub_signature_256: Optional[str] = Header(default=None, alias="X-Hub-Signature-256"),
) -> Dict[str, Any]:
    """Verify GitHub HMAC-SHA256 signature and handle pull_request & deployment_status events."""
    raw_body = await request.body()
    _verify_github_webhook_signature(raw_body, x_hub_signature_256)

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON payload.")

    from pipeline import notifier

    repo_full_name = (payload.get("repository") or {}).get("full_name")

    if x_github_event == "pull_request":
        action = payload.get("action")
        pr = payload.get("pull_request") or {}
        pr_number = pr.get("number")
        pr_url = pr.get("html_url")
        branch_ref = (pr.get("head") or {}).get("ref")
        merged = bool(pr.get("merged"))

        with get_db() as conn:
            incident = _find_incident_for_webhook(
                conn, pr_number=pr_number, branch_ref=branch_ref, repo_full_name=repo_full_name
            )
            if not incident:
                return {"handled": True, "event": "pull_request", "matched_incident": None}

            inc_id = incident["id"]
            project_id = incident["project_id"]
            new_status = incident["status"]
            if action == "closed" and merged:
                new_status = "pr_merged"
                conn.execute(
                    "UPDATE incidents SET status = ?, pr_url = COALESCE(pr_url, ?) WHERE id = ?",
                    (new_status, pr_url, inc_id),
                )

        if action == "closed" and merged:
            log_agent_event(
                project_id,
                "webhook",
                "ok",
                f"GitHub PR #{pr_number} merged for INC-{inc_id} ({branch_ref})",
            )
        elif action == "closed" and not merged:
            log_agent_event(
                project_id,
                "webhook",
                "warn",
                f"GitHub PR #{pr_number} closed without merge for INC-{inc_id}",
            )
        else:
            log_agent_event(
                project_id,
                "webhook",
                "info",
                f"GitHub pull_request ({action}) received for PR #{pr_number} / INC-{inc_id}",
            )

        return {
            "handled": True,
            "event": "pull_request",
            "action": action,
            "incident_id": inc_id,
            "status": new_status,
        }

    if x_github_event == "deployment_status":
        dep_status = payload.get("deployment_status") or {}
        deployment = payload.get("deployment") or {}
        state = (dep_status.get("state") or "").lower()
        branch_ref = deployment.get("ref")
        environment = deployment.get("environment") or "production"
        target_url = dep_status.get("target_url")
        description = dep_status.get("description") or ""

        with get_db() as conn:
            incident = _find_incident_for_webhook(
                conn, branch_ref=branch_ref, repo_full_name=repo_full_name
            )
            if not incident:
                return {"handled": True, "event": "deployment_status", "matched_incident": None}

            inc_dict = dict(incident)
            inc_id = inc_dict["id"]
            project_id = inc_dict["project_id"]

            if state == "success":
                conn.execute(
                    "UPDATE incidents SET status = 'deployed', resolved_at = ? WHERE id = ?",
                    (utc_now_iso(), inc_id),
                )
            elif state in ("failure", "error"):
                conn.execute(
                    "UPDATE incidents SET status = 'escalated' WHERE id = ?",
                    (inc_id,),
                )

        if state == "success":
            log_agent_event(
                project_id,
                "webhook",
                "ok",
                f"Deployment succeeded ({environment}) for INC-{inc_id} — marked deployed",
            )
            notifier.notify_incident(
                project_id=project_id,
                incident_id=inc_id,
                event_type="deployed",
                title=inc_dict["title"],
                summary=f"Fix deployed successfully to {environment}. {description}".strip(),
                pr_url=inc_dict["pr_url"] or target_url,
                severity=inc_dict["severity"],
            )
            return {
                "handled": True,
                "event": "deployment_status",
                "incident_id": inc_id,
                "status": "deployed",
            }

        if state in ("failure", "error"):
            log_agent_event(
                project_id,
                "webhook",
                "error",
                f"Deployment {state} ({environment}) for INC-{inc_id} — escalating",
            )
            notifier.notify_incident(
                project_id=project_id,
                incident_id=inc_id,
                event_type="escalation",
                title=f"Deployment Failed: {inc_dict['title']}",
                summary=f"Deployment to {environment} failed ({state}): {description or 'Check deployment logs.'}",
                pr_url=inc_dict["pr_url"] or target_url,
                severity="CRITICAL",
            )
            return {
                "handled": True,
                "event": "deployment_status",
                "incident_id": inc_id,
                "status": "escalated",
            }

        log_agent_event(
            project_id,
            "webhook",
            "info",
            f"Deployment status '{state}' ({environment}) received for INC-{inc_id}",
        )
        return {
            "handled": True,
            "event": "deployment_status",
            "incident_id": inc_id,
            "status": inc_dict["status"],
        }

    return {"handled": False, "event": x_github_event}
