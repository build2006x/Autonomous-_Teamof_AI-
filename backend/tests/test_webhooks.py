"""Tests for POST /webhooks/github (HMAC signature verification, pull_request, deployment_status)."""

import hashlib
import hmac
import json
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

WEBHOOK_SECRET = "war_room_test_webhook_secret"


def _sign(body_bytes: bytes, secret: str = WEBHOOK_SECRET) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()


def _create_pr_incident(client: TestClient):
    r = client.post(
        "/api/auth/signup",
        json={"name": "Dev", "email": "wh@warroom.dev", "password": "password123"},
    )
    headers = {"Authorization": f"Bearer {r.json()['token']}"}
    sim = client.post(
        "/api/monitor/simulate-incident",
        headers=headers,
        json={"status_code": 500, "error_message": "HTTP 500"},
    )
    inc_id = sim.json()["incident"]["id"]
    with get_db() as conn:
        conn.execute(
            "UPDATE incidents SET status = 'pr_opened', pr_branch = ?, pr_number = 77, pr_url = ? WHERE id = ?",
            (f"fix/incident-{inc_id}", "https://github.com/build2006x/DevMode/pull/77", inc_id),
        )
    return inc_id, headers


def test_webhook_rejects_invalid_signature(monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", WEBHOOK_SECRET)
    with TestClient(app) as client:
        resp = client.post(
            "/webhooks/github",
            content=b'{"action":"opened"}',
            headers={
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": "sha256=bad_signature",
            },
        )
        assert resp.status_code == 401


def test_webhook_pull_request_merged_and_deployment_success(monkeypatch):
    if DB_PATH.exists():
        DB_PATH.unlink()

    sent_emails = []

    def fake_post(url, headers=None, json=None, timeout=15.0):
        sent_emails.append(json)
        return httpx.Response(202, request=httpx.Request("POST", url))

    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", WEBHOOK_SECRET)
    monkeypatch.setenv("SENDGRID_API_KEY", "SG.fake_key_12345")
    monkeypatch.setattr(notifier.httpx, "post", fake_post)

    try:
        with TestClient(app) as client:
            inc_id, _ = _create_pr_incident(client)
            sent_emails.clear()

            # 1. pull_request merged
            pr_payload = json.dumps(
                {
                    "action": "closed",
                    "repository": {"full_name": "build2006x/DevMode"},
                    "pull_request": {
                        "number": 77,
                        "merged": True,
                        "html_url": "https://github.com/build2006x/DevMode/pull/77",
                        "head": {"ref": f"fix/incident-{inc_id}"},
                    },
                }
            ).encode("utf-8")
            r1 = client.post(
                "/webhooks/github",
                content=pr_payload,
                headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": _sign(pr_payload)},
            )
            assert r1.status_code == 200, r1.text
            assert r1.json()["status"] == "pr_merged"

            # 2. deployment_status success -> marks deployed and notifies team
            dep_payload = json.dumps(
                {
                    "repository": {"full_name": "build2006x/DevMode"},
                    "deployment": {"ref": f"fix/incident-{inc_id}", "environment": "production"},
                    "deployment_status": {"state": "success", "description": "Deployed cleanly"},
                }
            ).encode("utf-8")
            r2 = client.post(
                "/webhooks/github",
                content=dep_payload,
                headers={"X-GitHub-Event": "deployment_status", "X-Hub-Signature-256": _sign(dep_payload)},
            )
            assert r2.status_code == 200, r2.text
            assert r2.json()["status"] == "deployed"
            assert len(sent_emails) == 1
            assert "Deployed" in sent_emails[0]["personalizations"][0]["subject"]

            with get_db() as conn:
                row = conn.execute("SELECT status FROM incidents WHERE id = ?", (inc_id,)).fetchone()
            assert row["status"] == "deployed"
    finally:
        if DB_PATH.exists():
            DB_PATH.unlink()


def test_webhook_deployment_failure_escalates(monkeypatch):
    if DB_PATH.exists():
        DB_PATH.unlink()

    sent_emails = []

    def fake_post(url, headers=None, json=None, timeout=15.0):
        sent_emails.append(json)
        return httpx.Response(202, request=httpx.Request("POST", url))

    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", WEBHOOK_SECRET)
    monkeypatch.setenv("SENDGRID_API_KEY", "SG.fake_key_12345")
    monkeypatch.setattr(notifier.httpx, "post", fake_post)

    try:
        with TestClient(app) as client:
            inc_id, _ = _create_pr_incident(client)
            sent_emails.clear()

            dep_fail = json.dumps(
                {
                    "repository": {"full_name": "build2006x/DevMode"},
                    "deployment": {"ref": f"fix/incident-{inc_id}", "environment": "production"},
                    "deployment_status": {"state": "failure", "description": "Healthcheck failed on rollout"},
                }
            ).encode("utf-8")
            r = client.post(
                "/webhooks/github",
                content=dep_fail,
                headers={"X-GitHub-Event": "deployment_status", "X-Hub-Signature-256": _sign(dep_fail)},
            )
            assert r.status_code == 200, r.text
            assert r.json()["status"] == "escalated"
            assert len(sent_emails) == 1
            assert "Escalated" in sent_emails[0]["personalizations"][0]["subject"]

            with get_db() as conn:
                row = conn.execute("SELECT status FROM incidents WHERE id = ?", (inc_id,)).fetchone()
            assert row["status"] == "escalated"
    finally:
        if DB_PATH.exists():
            DB_PATH.unlink()
