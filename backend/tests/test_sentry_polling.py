"""Tests for automatic Sentry polling & deduplication inside the 5-minute monitor loop."""

import asyncio
import sys
from pathlib import Path

BACKEND_DIR = str(Path(__file__).resolve().parent.parent)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.database import DB_PATH, ensure_project_for_user, get_db, init_db, utc_now_iso
from app.services import monitor_service, sentry_service


def test_automatic_sentry_polling_triggers_on_new_issue_and_deduplicates(monkeypatch):
    if DB_PATH.exists():
        DB_PATH.unlink()
    init_db()

    # Simulate healthy HTTP 200 homepage
    async def fake_verify_url(url: str):
        return {
            "url": url,
            "final_url": url,
            "reachable": True,
            "is_healthy": True,
            "status_code": 200,
            "latency_ms": 42,
            "error_message": None,
        }

    current_issue = {"id": "998877", "title": "ZeroDivisionError: division by zero"}

    async def fake_fetch_sentry(api_key=None, org_slug=None, project_slug=None):
        return {
            "fetched": True,
            "organization": org_slug or "balance-6w",
            "project": project_slug or "clash_ofcommits",
            "issue_count": 1,
            "issue_id": current_issue["id"],
            "error_title": current_issue["title"],
            "stack_trace": f'  File "app/pay.py", line 14, in charge\n{current_issue["title"]}',
            "file_path": "app/pay.py",
            "line_number": 14,
            "issues": [],
            "hint_filenames": ["app/pay.py"],
        }

    monkeypatch.setattr(monitor_service, "verify_application_url", fake_verify_url)
    monkeypatch.setattr(sentry_service, "fetch_latest_unresolved_issue", fake_fetch_sentry)

    try:
        with get_db() as conn:
            uid = int(
                conn.execute(
                    "INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                    ("Poll Dev", "poll@warroom.dev", "hash", utc_now_iso()),
                ).lastrowid
            )
            proj = ensure_project_for_user(conn, uid)
            pid = int(proj["id"])
            conn.execute(
                "UPDATE projects SET app_url = 'https://myapp.dev', url_verified = 1, sentry_api_key = 'tok', sentry_verified = 1 WHERE id = ?",
                (pid,),
            )

        mgr = monitor_service.MonitorManager()

        # Check 1: HTTP 200 on app URL, but new Sentry issue #998877 -> auto-triggers incident
        r1 = asyncio.run(mgr.run_single_check(pid))
        assert r1["is_healthy"] is True
        assert r1["health_status"] == "degraded"
        assert r1["incident_id"] is not None

        # Check 2: Same Sentry issue #998877 -> deduplicated, no duplicate incident created
        r2 = asyncio.run(mgr.run_single_check(pid))
        assert r2["incident_id"] is None

        # Check 3: New Sentry issue #998878 -> auto-triggers a new incident
        current_issue["id"] = "998878"
        current_issue["title"] = "KeyError: 'customer_id'"
        r3 = asyncio.run(mgr.run_single_check(pid))
        assert r3["incident_id"] is not None
        assert r3["incident_id"] != r1["incident_id"]

        with get_db() as conn:
            count = conn.execute("SELECT COUNT(*) FROM incidents WHERE project_id = ?", (pid,)).fetchone()[0]
        assert count == 2
    finally:
        if DB_PATH.exists():
            DB_PATH.unlink()
