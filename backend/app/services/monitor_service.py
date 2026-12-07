"""Background URL health monitoring agent (pings every 5 minutes) and incident pipeline."""

import asyncio
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional
import httpx

# Ensure standalone backend/incident_analyzer.py is importable
BACKEND_ROOT = str(Path(__file__).resolve().parent.parent.parent)
if BACKEND_ROOT not in sys.path:
    sys.path.insert(0, BACKEND_ROOT)

from pipeline import incident_analyzer, orchestrator  # noqa: E402
from pipeline.redact import redact_payload  # noqa: E402
from ..database import get_db, log_agent_event, utc_now_iso  # noqa: E402
from . import github_service, sentry_service  # noqa: E402

DEFAULT_MONITOR_INTERVAL_SECONDS = 60  # 1 minute


def normalize_url(url: str) -> str:
    cleaned = url.strip()
    if not cleaned.startswith(("http://", "https://")):
        cleaned = f"https://{cleaned}"
    return cleaned


async def verify_application_url(url: str) -> Dict[str, Any]:
    """Ping a URL once to verify reachability, HTTP status code, and response latency."""
    target = normalize_url(url)
    started = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=True) as client:
            resp = await client.get(
                target,
                headers={"User-Agent": "WAR-ROOM-Monitor/1.0"},
            )
        latency_ms = int((time.perf_counter() - started) * 1000)
        is_healthy = 200 <= resp.status_code < 400
        return {
            "url": target,
            "final_url": str(resp.url),
            "reachable": True,
            "is_healthy": is_healthy,
            "status_code": resp.status_code,
            "latency_ms": latency_ms,
            "error_message": None if is_healthy else f"HTTP {resp.status_code} {resp.reason_phrase}",
        }
    except Exception as exc:
        latency_ms = int((time.perf_counter() - started) * 1000)
        return {
            "url": target,
            "final_url": target,
            "reachable": False,
            "is_healthy": False,
            "status_code": None,
            "latency_ms": latency_ms,
            "error_message": str(exc),
        }


class MonitorManager:
    """Manages per-project 5-minute Python background monitoring jobs."""

    def __init__(self) -> None:
        self._tasks: Dict[int, asyncio.Task] = {}

    def is_running(self, project_id: int) -> bool:
        task = self._tasks.get(project_id)
        return task is not None and not task.done()

    async def start(self, project_id: int, interval_seconds: int = DEFAULT_MONITOR_INTERVAL_SECONDS) -> None:
        if self.is_running(project_id):
            return
        with get_db() as conn:
            conn.execute(
                """
                UPDATE projects
                SET monitoring_active = 1,
                    monitor_interval_seconds = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (interval_seconds, utc_now_iso(), project_id),
            )
        task = asyncio.create_task(self._monitor_loop(project_id, interval_seconds))
        self._tasks[project_id] = task
        log_agent_event(
            project_id,
            "monitor",
            "ok",
            f"Background monitoring agent started (interval={interval_seconds}s)",
        )

    async def stop(self, project_id: int) -> None:
        task = self._tasks.pop(project_id, None)
        if task and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        with get_db() as conn:
            conn.execute(
                """
                UPDATE projects
                SET monitoring_active = 0,
                    updated_at = ?
                WHERE id = ?
                """,
                (utc_now_iso(), project_id),
            )
        log_agent_event(project_id, "monitor", "warn", "Background monitoring agent stopped")

    async def stop_all(self) -> None:
        for pid in list(self._tasks.keys()):
            task = self._tasks.pop(pid, None)
            if task and not task.done():
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass

    async def resume_active_monitors(self) -> None:
        """Resume any monitors that were active before server restart."""
        with get_db() as conn:
            rows = conn.execute(
                "SELECT id, monitor_interval_seconds FROM projects WHERE monitoring_active = 1 AND app_url IS NOT NULL"
            ).fetchall()
        for row in rows:
            interval = row["monitor_interval_seconds"] or DEFAULT_MONITOR_INTERVAL_SECONDS
            await self.start(row["id"], interval)

    async def _monitor_loop(self, project_id: int, interval_seconds: int) -> None:
        try:
            while True:
                await self.run_single_check(project_id)
                await asyncio.sleep(interval_seconds)
        except asyncio.CancelledError:
            return

    async def run_single_check(self, project_id: int) -> Dict[str, Any]:
        """Ping the project's app URL once, record health, and trigger Sentry + Analyzer on error."""
        with get_db() as conn:
            project = conn.execute(
                "SELECT * FROM projects WHERE id = ?", (project_id,)
            ).fetchone()
        if not project or not project["app_url"]:
            return {"error": "Application URL not configured"}

        project_dict = dict(project)
        log_agent_event(project_id, "monitor", "info", f"GET {project_dict['app_url']} ...")
        result = await verify_application_url(project_dict["app_url"])
        checked_at = utc_now_iso()
        health_status = "healthy" if result["is_healthy"] else "down"

        if result["is_healthy"]:
            log_agent_event(
                project_id,
                "monitor",
                "ok",
                f"Healthy: HTTP {result['status_code']} in {result['latency_ms']}ms",
            )
        else:
            log_agent_event(
                project_id,
                "monitor",
                "error",
                f"Failure detected: {result['error_message'] or 'Unreachable'} ({result['latency_ms']}ms)",
            )

        with get_db() as conn:
            conn.execute(
                """
                INSERT INTO health_checks (project_id, checked_at, status_code, latency_ms, is_healthy, error_message)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    project_id,
                    checked_at,
                    result["status_code"],
                    result["latency_ms"],
                    1 if result["is_healthy"] else 0,
                    result["error_message"],
                ),
            )
            conn.execute(
                """
                UPDATE projects
                SET last_check_at = ?,
                    last_status_code = ?,
                    last_latency_ms = ?,
                    health_status = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    checked_at,
                    result["status_code"],
                    result["latency_ms"],
                    health_status,
                    checked_at,
                    project_id,
                ),
            )

        incident_id: Optional[int] = None
        if not result["is_healthy"]:
            incident_id = await self.trigger_incident_analysis(
                project=project_dict,
                health_check={
                    "checked_at": checked_at,
                    "status_code": result["status_code"],
                    "latency_ms": result["latency_ms"],
                    "error_message": result["error_message"],
                },
            )
        else:
            # Automatic Sentry polling: catch new unresolved Sentry issues even when homepage returns HTTP 200
            effective_sentry_token = sentry_service.get_sentry_auth_token(project_dict.get("sentry_api_key"))
            if effective_sentry_token:
                effective_org = project_dict.get("sentry_org") or sentry_service.DEFAULT_SENTRY_ORG
                effective_proj = project_dict.get("sentry_project") or sentry_service.DEFAULT_SENTRY_PROJECT
                try:
                    sentry_data = await sentry_service.fetch_latest_unresolved_issue(
                        api_key=effective_sentry_token,
                        org_slug=effective_org,
                        project_slug=effective_proj,
                    )
                    issue_id = str(sentry_data.get("issue_id") or "")
                    event_id = str(sentry_data.get("event_id") or "")
                    last_seen = str(sentry_data.get("last_seen") or "")
                    sentry_marker = (
                        f"{issue_id}:{event_id}"
                        if event_id
                        else (f"{issue_id}:{last_seen}" if last_seen else issue_id)
                    )
                    last_seen_id = str(project_dict.get("last_sentry_issue_id") or "")
                    if sentry_data.get("fetched") and issue_id and sentry_marker != last_seen_id:
                        health_status = "degraded"
                        with get_db() as conn:
                            conn.execute(
                                "UPDATE projects SET last_sentry_issue_id = ?, health_status = ?, updated_at = ? WHERE id = ?",
                                (sentry_marker, health_status, utc_now_iso(), project_id),
                            )
                        loc_str = (
                            f"{sentry_data.get('file_path')}:{sentry_data.get('line_number')}"
                            if sentry_data.get("file_path")
                            else "no frame location"
                        )
                        log_agent_event(
                            project_id,
                            "sentry",
                            "warn",
                            f"Sentry poll detected new unresolved issue #{issue_id}: {sentry_data.get('error_title')} ({loc_str})",
                        )
                        incident_id = await self.trigger_incident_analysis(
                            project=project_dict,
                            health_check={
                                "checked_at": checked_at,
                                "status_code": result["status_code"],
                                "latency_ms": result["latency_ms"],
                                "error_message": f"Sentry issue detected: {sentry_data.get('error_title')}",
                            },
                            prefetched_sentry_data=sentry_data,
                        )
                    else:
                        log_agent_event(
                            project_id,
                            "sentry",
                            "info",
                            f"Sentry poll ({effective_org}/{effective_proj}): no new unresolved issues",
                        )
                except Exception as exc:
                    log_agent_event(project_id, "sentry", "warn", f"Sentry poll skipped: {exc}")

        return {
            **result,
            "checked_at": checked_at,
            "health_status": health_status,
            "incident_id": incident_id,
        }

    async def trigger_incident_analysis(
        self,
        project: Dict[str, Any],
        health_check: Dict[str, Any],
        prefetched_sentry_data: Optional[Dict[str, Any]] = None,
    ) -> int:
        """Fetch Sentry errors/logs -> read GitHub repo code -> run Python analyzer -> save incident."""
        project_id = project["id"]
        sentry_data: Dict[str, Any] = prefetched_sentry_data or {"fetched": False, "issues": [], "hint_filenames": []}
        effective_sentry_token = sentry_service.get_sentry_auth_token(project.get("sentry_api_key"))
        effective_sentry_org = project.get("sentry_org") or sentry_service.DEFAULT_SENTRY_ORG
        effective_sentry_proj = project.get("sentry_project") or sentry_service.DEFAULT_SENTRY_PROJECT

        if prefetched_sentry_data is None and effective_sentry_token:
            log_agent_event(
                project_id,
                "sentry",
                "info",
                f"Querying Sentry API for latest unresolved issue ({effective_sentry_org}/{effective_sentry_proj})",
            )
            try:
                sentry_data = await sentry_service.fetch_latest_unresolved_issue(
                    api_key=effective_sentry_token,
                    org_slug=effective_sentry_org,
                    project_slug=effective_sentry_proj,
                )
                if sentry_data.get("fetched") and sentry_data.get("error_title"):
                    loc_str = (
                        f"{sentry_data.get('file_path')}:{sentry_data.get('line_number')}"
                        if sentry_data.get("file_path")
                        else "no frame location"
                    )
                    log_agent_event(
                        project_id,
                        "sentry",
                        "ok",
                        f"Fetched Sentry issue: {sentry_data['error_title']} ({loc_str})",
                    )
                else:
                    log_agent_event(
                        project_id,
                        "sentry",
                        "warn",
                        f"Sentry note: {sentry_data.get('reason', 'No unresolved issues found')}",
                    )
            except Exception as exc:
                sentry_data = {
                    "fetched": False,
                    "reason": f"Sentry fetch failed: {exc}",
                    "issues": [],
                    "hint_filenames": [],
                }
                log_agent_event(project_id, "sentry", "error", f"Sentry API request failed: {exc}")
        elif prefetched_sentry_data is None:
            log_agent_event(
                project_id,
                "sentry",
                "warn",
                "SENTRY_AUTH_TOKEN not set in env and no project Sentry key configured; skipping Sentry fetch",
            )

        if sentry_data.get("fetched") and sentry_data.get("issue_id"):
            s_issue_id = str(sentry_data["issue_id"])
            s_event_id = str(sentry_data.get("event_id") or "")
            s_last_seen = str(sentry_data.get("last_seen") or "")
            s_marker = (
                f"{s_issue_id}:{s_event_id}"
                if s_event_id
                else (f"{s_issue_id}:{s_last_seen}" if s_last_seen else s_issue_id)
            )
            with get_db() as conn:
                conn.execute(
                    "UPDATE projects SET last_sentry_issue_id = ? WHERE id = ?",
                    (s_marker, project_id),
                )

        repo_files = []
        if project.get("github_token") and project.get("repo_full_name"):
            log_agent_event(
                project_id,
                "github",
                "info",
                f"Reading relevant source files from {project['repo_full_name']}@{project.get('repo_default_branch') or 'main'}",
            )
            try:
                repo_files = await github_service.collect_relevant_code(
                    token=project["github_token"],
                    repo_full_name=project["repo_full_name"],
                    branch=project.get("repo_default_branch") or "main",
                    hint_filenames=sentry_data.get("hint_filenames") or [],
                )
                log_agent_event(
                    project_id,
                    "github",
                    "ok",
                    f"Loaded {len(repo_files)} repository file(s) for root-cause analysis",
                )
            except Exception as exc:
                repo_files = []
                log_agent_event(project_id, "github", "error", f"GitHub read failed: {exc}")
        else:
            log_agent_event(project_id, "github", "warn", "GitHub repository not connected; skipping code read")

        # Redact tokens, emails, and IP addresses from all payloads before orchestration / LLM calls
        log_agent_event(project_id, "redact", "info", "Redacting tokens, emails, and IPs via redact.py (Presidio + regex)")
        safe_health_check = redact_payload(health_check)
        safe_sentry_data = redact_payload(sentry_data)
        safe_repo_files = redact_payload(repo_files)

        # Execute the 7-node LangGraph orchestrator (persists every step to `incidents` & Live Agent Feed)
        return orchestrator.run_incident_orchestrator(
            project_id=project_id,
            app_url=project.get("app_url") or "",
            health_check=safe_health_check,
            sentry_data=safe_sentry_data,
            repo_files=safe_repo_files,
            repo_full_name=project.get("repo_full_name"),
            github_token=project.get("github_token"),
        )


monitor_manager = MonitorManager()
