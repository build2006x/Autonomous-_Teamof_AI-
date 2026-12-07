"""Tests for free Google Gmail SMTP notifier and 1-click Sentry project selector."""

import sys
from pathlib import Path

BACKEND_DIR = str(Path(__file__).resolve().parent.parent)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from fastapi.testclient import TestClient
from pipeline import notifier
from app.main import app
from app.database import DB_PATH, ensure_project_for_user, get_db, init_db, utc_now_iso


def test_gmail_smtp_sends_approval_email(monkeypatch):
    if DB_PATH.exists():
        DB_PATH.unlink()
    init_db()

    sent = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout=15):
            sent["host"] = host
            sent["port"] = port

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def login(self, user, password):
            sent["user"] = user
            sent["password"] = password

        def sendmail(self, from_addr, to_addrs, msg):
            sent["from"] = from_addr
            sent["to"] = to_addrs
            sent["msg"] = msg

    monkeypatch.setenv("GMAIL_USER", "warroom.dev@gmail.com")
    monkeypatch.setenv("GMAIL_APP_PASSWORD", "abcd efgh ijkl mnop")
    monkeypatch.setattr(notifier.smtplib, "SMTP_SSL", FakeSMTP)

    try:
        with get_db() as conn:
            uid = int(
                conn.execute(
                    "INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                    ("Dev", "dev@gmail.com", "hash", utc_now_iso()),
                ).lastrowid
            )
            pid = int(ensure_project_for_user(conn, uid)["id"])

        res = notifier.notify_incident(
            project_id=pid,
            incident_id=7,
            event_type="pass",
            title="ZeroDivisionError in calc.py",
            summary="Division by zero fixed and tested in sandbox.",
        )

        assert res["email"]["sent"] is True
        assert res["email"]["provider"] == "gmail"
        assert sent["host"] == "smtp.gmail.com"
        assert sent["port"] == 465
        assert sent["password"] == "abcdefghijklmnop"
        assert sent["to"] == ["dev@gmail.com"]
        import email as email_lib

        parsed_msg = email_lib.message_from_string(sent["msg"])
        decoded_parts = [p.get_payload(decode=True).decode("utf-8") for p in parsed_msg.get_payload()]
        assert any("/api/incidents/7/email-decision?token=" in part for part in decoded_parts)
    finally:
        if DB_PATH.exists():
            DB_PATH.unlink()


def test_select_sentry_project_endpoint():
    if DB_PATH.exists():
        DB_PATH.unlink()
    try:
        with TestClient(app) as client:
            r = client.post(
                "/api/auth/signup",
                json={"name": "Dev", "email": "sproj@warroom.dev", "password": "password123"},
            )
            headers = {"Authorization": f"Bearer {r.json()['token']}"}
            sel = client.post(
                "/api/sentry/select-project",
                headers=headers,
                json={"sentry_org": "balance-6w", "sentry_project": "clash"},
            )
            assert sel.status_code == 200, sel.text
            proj = sel.json()["project"]
            assert proj["sentry_org"] == "balance-6w"
            assert proj["sentry_project"] == "clash"
    finally:
        if DB_PATH.exists():
            DB_PATH.unlink()
