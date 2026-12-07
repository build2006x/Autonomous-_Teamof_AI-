"""Tests for persistent recovery branch reuse, PR update, and signed one-click email approval."""

import re
import sys
from pathlib import Path
import httpx

BACKEND_DIR = str(Path(__file__).resolve().parent.parent)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from fastapi.testclient import TestClient
from pipeline import notifier
from app.main import app
from app.database import DB_PATH, get_db
from app.services import github_service


def test_email_approval_links_and_persistent_recovery_branch_reuse(monkeypatch):
    if DB_PATH.exists():
        DB_PATH.unlink()

    sent_emails = []
    pr_calls = []

    def fake_sendgrid_post(url, headers=None, json=None, timeout=15.0):
        sent_emails.append(json)
        return httpx.Response(202, request=httpx.Request("POST", url))

    async def fake_create_or_update_pr(**kwargs):
        pr_calls.append(kwargs)
        is_update = len(pr_calls) > 1
        return {
            "branch": kwargs["new_branch"],
            "branch_created": not is_update,
            "pr_updated": is_update,
            "pr_number": 101,
            "pr_url": "https://github.com/build2006x/DevMode/pull/101",
            "state": "open",
        }

    monkeypatch.setenv("SENDGRID_API_KEY", "SG." + "fake_email_approval_key_123")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_" + "fake_recovery_branch_token_123456")
    monkeypatch.setattr(notifier.httpx, "post", fake_sendgrid_post)
    monkeypatch.setattr(github_service, "create_fix_branch_and_pr", fake_create_or_update_pr)

    try:
        with TestClient(app) as client:
            r = client.post(
                "/api/auth/signup",
                json={"name": "Dev", "email": "email_approve@warroom.dev", "password": "password123"},
            )
            headers = {"Authorization": f"Bearer {r.json()['token']}"}

            # 1. Trigger incident 1 -> SendGrid email must include signed Approve & Reject links
            sim1 = client.post(
                "/api/monitor/simulate-incident",
                headers=headers,
                json={"status_code": 500, "error_message": "HTTP 500"},
            )
            inc1 = sim1.json()["incident"]["id"]
            assert len(sent_emails) == 1
            plain = sent_emails[0]["content"][0]["value"]
            approve_match = re.search(rf"/api/incidents/{inc1}/email-decision\?token=([A-Za-z0-9_.\-]+)", plain)
            assert approve_match is not None, plain

            # 2. Tampered token must return 401
            bad = client.get(f"/api/incidents/{inc1}/email-decision?token=tampered.invalid.token")
            assert bad.status_code == 401

            # 3. Click valid signed Approve link from email -> pushes to persistent recovery branch & opens PR #101
            ok_approve = client.get(f"/api/incidents/{inc1}/email-decision?token={approve_match.group(1)}")
            assert ok_approve.status_code == 200, ok_approve.text
            assert "war-room/recovery-devmode" in ok_approve.text
            assert "pull/101" in ok_approve.text

            # 4. Trigger incident 2 and approve -> reuses the EXACT same persistent recovery branch & updates PR #101
            sim2 = client.post(
                "/api/monitor/simulate-incident",
                headers=headers,
                json={"status_code": 502, "error_message": "Bad Gateway"},
            )
            inc2 = sim2.json()["incident"]["id"]
            ap2 = client.post(f"/api/incidents/{inc2}/approve", headers=headers)
            assert ap2.status_code == 200
            assert pr_calls[0]["new_branch"] == pr_calls[1]["new_branch"] == "war-room/recovery-devmode"
            assert ap2.json()["pr"]["pr_updated"] is True

            # 5. Trigger incident 3 and click signed Reject link from email -> marks rejected, pushes nothing
            sim3 = client.post(
                "/api/monitor/simulate-incident",
                headers=headers,
                json={"status_code": 503, "error_message": "Service Unavailable"},
            )
            inc3 = sim3.json()["incident"]["id"]
            last_plain = sent_emails[-1]["content"][0]["value"]
            all_links = re.findall(rf"/api/incidents/{inc3}/email-decision\?token=([A-Za-z0-9_.\-]+)", last_plain)
            assert len(all_links) == 2
            rej_resp = client.get(f"/api/incidents/{inc3}/email-decision?token={all_links[1]}")
            assert rej_resp.status_code == 200
            assert "Rejected" in rej_resp.text
            assert len(pr_calls) == 2  # nothing pushed to GitHub on reject

            with get_db() as conn:
                row3 = conn.execute("SELECT status FROM incidents WHERE id = ?", (inc3,)).fetchone()
            assert row3["status"] == "rejected"
    finally:
        if DB_PATH.exists():
            DB_PATH.unlink()
