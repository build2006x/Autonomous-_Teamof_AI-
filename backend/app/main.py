"""WAR ROOM FastAPI application entry point and REST API routes."""

from contextlib import asynccontextmanager
import json
import re
from typing import Any, Dict, List

from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware

from .auth import (
    create_access_token,
    get_current_user,
    hash_password,
    verify_password,
)
from .database import ensure_project_for_user, get_db, init_db, log_agent_event, utc_now_iso
from .schemas import (
    AppUrlVerifyRequest,
    GitHubConnectRequest,
    GitHubSelectRepoRequest,
    LoginRequest,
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
            WHERE project_id = ?
            ORDER BY id DESC
            LIMIT 60
            """,
            (project["id"],),
        ).fetchall()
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
    }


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


@app.post("/api/incidents/{incident_id}/approve")
async def approve_incident_fix(
    incident_id: int,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    """Once approved by the developer, create a new branch, commit the patch, and open a PR."""
    with get_db() as conn:
        project = ensure_project_for_user(conn, current_user["id"])
        incident = conn.execute(
            "SELECT * FROM incidents WHERE id = ? AND project_id = ?",
            (incident_id, project["id"]),
        ).fetchone()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found.")
    if not project["github_token"] or not project["repo_full_name"]:
        raise HTTPException(
            status_code=400,
            detail="Connect a GitHub repository to create a branch and open a Pull Request.",
        )

    patch = json.loads(incident["proposed_patch"] or "{}")
    file_path = patch.get("file_path") or "WAR_ROOM_INCIDENT_FIX.md"
    new_content = patch.get("new_content") or incident["report_markdown"]

    slug = re.sub(r"[^a-z0-9]+", "-", incident["title"].lower()).strip("-")[:28] or "fix"
    branch_name = f"war-room/fix-{incident_id}-{slug}"
    commit_msg = f"fix(war-room): {incident['title'][:72]}"
    pr_title = f"[WAR ROOM] Fix: {incident['title'][:80]}"
    pr_body = (
        f"## Automated Incident Fix — WAR ROOM\n\n"
        f"{incident['report_markdown']}\n\n"
        f"---\n*Opened by WAR ROOM after developer approval for review.*"
    )

    try:
        pr_info = await github_service.create_fix_branch_and_pr(
            token=project["github_token"],
            repo_full_name=project["repo_full_name"],
            base_branch=project["repo_default_branch"] or "main",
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

    log_agent_event(
        project["id"],
        "pr",
        "ok",
        f"Approved INC-{incident_id}: created branch {pr_info['branch']} & opened PR #{pr_info['pr_number']}",
    )
    return {"pr": pr_info, "incident": _serialize_incident(updated)}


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
