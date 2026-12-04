"""Tests for POST /api/incidents/{id}/approve and /reject endpoints."""

import sys
from pathlib import Path

BACKEND_DIR = str(Path(__file__).resolve().parent.parent)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from fastapi.testclient import TestClient
from app.main import app
from app.database import DB_PATH, get_db
from app.services import github_service


def test_reject_marks_incident_rejected_and_pushes_nothing(monkeypatch):
    if DB_PATH.exists():
        DB_PATH.unlink()

    github_called = False

    async def fail_if_called(*args, **kwargs):
        nonlocal github_called
        github_called = True
        raise AssertionError("GitHub should not be called on reject")

    monkeypatch.setattr(github_service, "create_fix_branch_and_pr", fail_if_called)

    try:
        with TestClient(app) as client:
            r = client.post(
                "/api/auth/signup",
                json={"name": "Dev", "email": "rej@warroom.dev", "password": "password123"},
            )
            headers = {"Authorization": f"Bearer {r.json()['token']}"}
            sim = client.post(
                "/api/monitor/simulate-incident",
                headers=headers,
                json={"status_code": 500, "error_message": "HTTP 500"},
            )
            inc_id = sim.json()["incident"]["id"]

            rej = client.post(f"/api/incidents/{inc_id}/reject", headers=headers)
            assert rej.status_code == 200, rej.text
            inc = rej.json()["incident"]
            assert inc["status"] == "rejected"
            assert inc["pr_url"] is None
            assert inc["pr_branch"] is None
            assert github_called is False
    finally:
        if DB_PATH.exists():
            DB_PATH.unlink()


def test_approve_starts_github_step_and_opens_pr(monkeypatch):
    if DB_PATH.exists():
        DB_PATH.unlink()

    captured = {}

    async def fake_create_pr(**kwargs):
        captured.update(kwargs)
        return {
            "branch": kwargs["new_branch"],
            "pr_number": 42,
            "pr_url": "https://github.com/build2006x/DevMode/pull/42",
            "state": "open",
        }

    fake_gh_token = "ghp_" + "env_test_token_1234567890abcdef"
    monkeypatch.setenv("GITHUB_TOKEN", fake_gh_token)
    monkeypatch.setattr(github_service, "create_fix_branch_and_pr", fake_create_pr)

    try:
        with TestClient(app) as client:
            r = client.post(
                "/api/auth/signup",
                json={"name": "Dev", "email": "app@warroom.dev", "password": "password123"},
            )
            headers = {"Authorization": f"Bearer {r.json()['token']}"}

            sim = client.post(
                "/api/monitor/simulate-incident",
                headers=headers,
                json={"status_code": 500, "error_message": "HTTP 500"},
            )
            inc_id = sim.json()["incident"]["id"]

            ap = client.post(f"/api/incidents/{inc_id}/approve", headers=headers)
            assert ap.status_code == 200, ap.text
            body = ap.json()
            assert captured["new_branch"] == "war-room/recovery-devmode"
            assert captured["token"] == fake_gh_token
            assert "## Issue Summary" in captured["pr_body"]
            assert "## Changes Made" in captured["pr_body"]
            assert "## Test Results" in captured["pr_body"]
            assert body["pr"]["pr_number"] == 42
            assert body["incident"]["status"] == "pr_opened"
            assert body["incident"]["pr_branch"] == "war-room/recovery-devmode"
            assert body["incident"]["pr_url"] == "https://github.com/build2006x/DevMode/pull/42"

            # Verify PR URL & persistent recovery branch are saved in SQLite
            with get_db() as conn:
                row = conn.execute("SELECT pr_url, pr_branch FROM incidents WHERE id = ?", (inc_id,)).fetchone()
                proj = conn.execute("SELECT recovery_branch FROM projects LIMIT 1").fetchone()
            assert row["pr_url"] == "https://github.com/build2006x/DevMode/pull/42"
            assert row["pr_branch"] == "war-room/recovery-devmode"
            assert proj["recovery_branch"] == "war-room/recovery-devmode"
    finally:
        if DB_PATH.exists():
            DB_PATH.unlink()
