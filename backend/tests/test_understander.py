"""Tests for agents/understander.py and its integration into orchestrator state."""

import json
import sys
from pathlib import Path

BACKEND_DIR = str(Path(__file__).resolve().parent.parent)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from agents.understander import understand_stack_trace, understand_stack_trace_json
from pipeline import orchestrator
from app.database import DB_PATH, ensure_project_for_user, get_db, init_db, utc_now_iso


def test_understander_returns_valid_json_one_paragraph_and_confidence():
    trace = (
        "Traceback (most recent call last):\n"
        '  File "app/payments.py", line 87, in charge_customer\n'
        "    total = amount / count\n"
        "ZeroDivisionError: division by zero for <REDACTED_EMAIL>"
    )
    raw_json = understand_stack_trace_json(trace, app_url="https://api.example.com", status_code=500)
    data = json.loads(raw_json)

    assert set(data.keys()) == {"problem_statement", "confidence"}
    assert isinstance(data["problem_statement"], str)
    assert len(data["problem_statement"]) > 20
    assert "\n" not in data["problem_statement"]
    assert "ZeroDivisionError" in data["problem_statement"]
    assert "app/payments.py" in data["problem_statement"]
    assert 0.0 <= data["confidence"] <= 1.0
    assert data["confidence"] >= 0.8


def test_understander_low_confidence_on_empty_trace():
    result = understand_stack_trace("")
    assert isinstance(result["problem_statement"], str)
    assert "\n" not in result["problem_statement"]
    assert 0.0 <= result["confidence"] <= 0.5


def test_orchestrator_understand_node_saves_problem_statement_and_confidence():
    if DB_PATH.exists():
        DB_PATH.unlink()
    init_db()
    try:
        with get_db() as conn:
            cur = conn.execute(
                "INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                ("Dev", "under@warroom.dev", "hash", utc_now_iso()),
            )
            proj = ensure_project_for_user(conn, int(cur.lastrowid))
            project_id = int(proj["id"])
            inc_cur = conn.execute(
                """
                INSERT INTO incidents (project_id, triggered_at, status, severity, title, summary, root_cause)
                VALUES (?, ?, 'analyzing', 'HIGH', 'Analyzing...', '', '')
                """,
                (project_id, utc_now_iso()),
            )
            incident_id = int(inc_cur.lastrowid)

        state: orchestrator.WarRoomState = {
            "project_id": project_id,
            "incident_id": incident_id,
            "incident": {
                "app_url": "https://demo.app",
                "health_check": {"status_code": 500, "latency_ms": 200, "error_message": "HTTP 500"},
                "sentry_data": {
                    "fetched": True,
                    "error_title": "KeyError: 'user_id'",
                    "stack_trace": '  File "app/session.py", line 31, in load_user\nKeyError: \'user_id\'',
                    "issues": [],
                },
                "repo_files": [],
            },
            "problem": {},
            "location": {},
            "patch": {},
            "test_result": {},
            "retry_count": 0,
            "confidence": 0.0,
            "decision": "",
            "steps_log": [],
        }

        out = orchestrator.understand_node(state)
        assert "problem_statement" in out["problem"]
        assert "\n" not in out["problem"]["problem_statement"]
        assert "KeyError" in out["problem"]["problem_statement"]
        assert 0.0 <= out["confidence"] <= 1.0

        with get_db() as conn:
            row = conn.execute("SELECT summary, confidence FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        assert row["summary"] == out["problem"]["problem_statement"]
        assert abs(row["confidence"] - out["confidence"]) < 1e-6
    finally:
        if DB_PATH.exists():
            DB_PATH.unlink()
