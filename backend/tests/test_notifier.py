"""Tests for notifier.py (SendGrid email + live dashboard feed on pass, escalation, and PR opened)."""

import sys
from pathlib import Path
import httpx

BACKEND_DIR = str(Path(__file__).resolve().parent.parent)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from fastapi.testclient import TestClient
from pipeline import incident_analyzer
from pipeline import notifier
from pipeline import orchestrator
from app.main import app
from app.database import DB_PATH, ensure_project_for_user, get_db, init_db, utc_now_iso
from app.services import github_service


def test_sendgrid_email_and_live_feed_on_pr_opened(monkeypatch):
    if DB_PATH.exists():
        DB_PATH.unlink()

    sent_payloads = []

    def fake_post(url, headers=None, json=None, timeout=15.0):
        sent_payloads.append({"url": url, "headers": headers, "json": json})
        return httpx.Response(202, request=httpx.Request("POST", url))

    async def fake_create_pr(**kwargs):
        return {
            "branch": kwargs["new_branch"],
            "pr_number": 99,
            "pr_url": "https://github.com/build2006x/DevMode/pull/99",
            "state": "open",
        }

    monkeypatch.setenv("SENDGRID_API_KEY", "SG." + "fake_sendgrid_key_12345")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_" + "fake_token_1234567890abcdef")
    monkeypatch.setattr(notifier.httpx, "post", fake_post)
    monkeypatch.setattr(github_service, "create_fix_branch_and_pr", fake_create_pr)

    try:
        with TestClient(app) as client:
            r = client.post(
                "/api/auth/signup",
                json={"name": "Dev", "email": "notify@warroom.dev", "password": "password123"},
            )
            headers = {"Authorization": f"Bearer {r.json()['token']}"}

            # Trigger incident -> pass notification should fire
            sim = client.post(
                "/api/monitor/simulate-incident",
                headers=headers,
                json={"status_code": 500, "error_message": "HTTP 500"},
            )
            inc_id = sim.json()["incident"]["id"]
            assert len(sent_payloads) == 1
            assert sent_payloads[0]["url"] == notifier.SENDGRID_API_URL
            assert "Fix Verified" in sent_payloads[0]["json"]["personalizations"][0]["subject"]

            # Approve -> pr_opened notification should fire with PR URL
            ap = client.post(f"/api/incidents/{inc_id}/approve", headers=headers)
            assert ap.status_code == 200, ap.text
            assert len(sent_payloads) == 2
            pr_email = sent_payloads[1]["json"]
            assert "Pull Request Opened" in pr_email["personalizations"][0]["subject"]
            assert "https://github.com/build2006x/DevMode/pull/99" in pr_email["content"][0]["value"]

            # Dashboard live feed should include notifier updates
            dash = client.get("/api/dashboard", headers=headers).json()
            notifier_events = [e for e in dash["agent_events"] if e["stage"] == "notifier"]
            assert len(notifier_events) >= 2
            assert any("[PASS]" in e["message"] for e in notifier_events)
            assert any("[PR_OPENED]" in e["message"] and "pull/99" in e["message"] for e in notifier_events)
    finally:
        if DB_PATH.exists():
            DB_PATH.unlink()


def test_notifier_triggers_on_escalation(monkeypatch):
    if DB_PATH.exists():
        DB_PATH.unlink()
    init_db()

    sent_payloads = []

    def fake_post(url, headers=None, json=None, timeout=15.0):
        sent_payloads.append(json)
        return httpx.Response(202, request=httpx.Request("POST", url))

    monkeypatch.setenv("SENDGRID_API_KEY", "SG.fake_sendgrid_key_12345")
    monkeypatch.setattr(notifier.httpx, "post", fake_post)
    monkeypatch.setattr(
        incident_analyzer,
        "_run_sandbox_verification",
        lambda _p: {
            "passed": False,
            "tests_run": 1,
            "tests_passed": 0,
            "regression_check": "Failed",
            "logs": ["[sandbox] Error"],
        },
    )

    try:
        with get_db() as conn:
            cur = conn.execute(
                "INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                ("Esc Dev", "esc@warroom.dev", "hash", utc_now_iso()),
            )
            proj = ensure_project_for_user(conn, int(cur.lastrowid))
            project_id = int(proj["id"])

        orchestrator.run_incident_orchestrator(
            project_id=project_id,
            app_url="https://demo.app",
            health_check={"status_code": 500, "latency_ms": 100, "error_message": "HTTP 500"},
            sentry_data={"fetched": False, "issues": []},
            repo_files=[{"path": "app/x.py", "content": "def x():\n    return 1\n"}],
        )

        assert len(sent_payloads) == 1
        assert "Escalated" in sent_payloads[0]["personalizations"][0]["subject"]
        with get_db() as conn:
            events = conn.execute(
                "SELECT message FROM agent_events WHERE project_id = ? AND stage = 'notifier'",
                (project_id,),
            ).fetchall()
        assert any("[ESCALATION]" in e["message"] for e in events)
    finally:
        if DB_PATH.exists():
            DB_PATH.unlink()
