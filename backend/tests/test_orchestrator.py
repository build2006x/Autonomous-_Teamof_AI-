"""Tests for LangGraph orchestrator.py (7 nodes, DB persistence, Live Agent Feed, retry & escalate)."""

import json
import sys
from pathlib import Path

BACKEND_DIR = str(Path(__file__).resolve().parent.parent)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from pipeline import incident_analyzer
from pipeline import orchestrator
from app.database import DB_PATH, ensure_project_for_user, get_db, init_db, utc_now_iso


def _setup_test_project() -> int:
    if DB_PATH.exists():
        DB_PATH.unlink()
    init_db()
    with get_db() as conn:
        cur = conn.execute(
            "INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
            ("Orch Dev", "orch@warroom.dev", "hash", utc_now_iso()),
        )
        user_id = int(cur.lastrowid)
        proj = ensure_project_for_user(conn, user_id)
        return int(proj["id"])


def test_graph_contains_all_seven_nodes():
    graph = orchestrator.build_war_room_graph()
    nodes = set(graph.nodes.keys())
    expected = {"understand", "locate", "generate", "test", "gate", "escalate", "notify"}
    assert expected.issubset(nodes), f"Missing nodes: {expected - nodes}"


def test_orchestrator_happy_path_saves_steps_and_pushes_feed():
    project_id = _setup_test_project()
    try:
        incident_id = orchestrator.run_incident_orchestrator(
            project_id=project_id,
            app_url="https://demo.warroom.dev",
            health_check={"status_code": 500, "latency_ms": 300, "error_message": "HTTP 500"},
            sentry_data={
                "fetched": True,
                "error_title": "ZeroDivisionError: division by zero",
                "file_path": "app/calc.py",
                "line_number": 12,
                "issues": [
                    {
                        "title": "ZeroDivisionError: division by zero",
                        "culprit": "app/calc.py",
                        "exceptions": [
                            {
                                "type": "ZeroDivisionError",
                                "value": "division by zero",
                                "frames": [{"filename": "app/calc.py", "function": "divide", "lineNo": 12, "inApp": True}],
                            }
                        ],
                    }
                ],
            },
            repo_files=[{"path": "app/calc.py", "content": "def divide(a, b):\n    return a / b\n"}],
        )

        with get_db() as conn:
            inc = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            events = conn.execute(
                "SELECT stage, level, message FROM agent_events WHERE project_id = ? ORDER BY id ASC",
                (project_id,),
            ).fetchall()

        assert inc["status"] == "pending_approval"
        assert inc["confidence"] >= 0.6
        steps = json.loads(inc["orchestrator_steps"])
        step_nodes = [s["node"] for s in steps]
        assert step_nodes == ["understand", "locate", "generate", "test", "gate", "notify"]

        event_stages = [e["stage"] for e in events]
        assert event_stages == ["understand", "locate", "generate", "test", "gate", "notify", "notifier"]
    finally:
        if DB_PATH.exists():
            DB_PATH.unlink()


def test_orchestrator_retries_and_escalates_on_failed_sandbox(monkeypatch):
    project_id = _setup_test_project()
    captured_problems = []
    orig_generate = orchestrator.generate_patch

    def spy_generate(**kwargs):
        captured_problems.append(kwargs.get("problem_statement", ""))
        return orig_generate(**kwargs)

    monkeypatch.setattr(orchestrator, "generate_patch", spy_generate)
    monkeypatch.setattr(
        incident_analyzer,
        "_run_sandbox_verification",
        lambda _patch: {
            "passed": False,
            "tests_run": 2,
            "tests_passed": 0,
            "regression_check": "Verification failed",
            "logs": ["[sandbox] SyntaxError in calc.py"],
        },
    )
    try:
        assert orchestrator.MAX_RETRIES == 3
        assert orchestrator.MIN_CONFIDENCE_THRESHOLD == 0.7

        incident_id = orchestrator.run_incident_orchestrator(
            project_id=project_id,
            app_url="https://demo.warroom.dev",
            health_check={"status_code": 500, "latency_ms": 400, "error_message": "HTTP 500"},
            sentry_data={"fetched": False, "issues": []},
            repo_files=[{"path": "app/broken.py", "content": "def x():\n    return 1\n"}],
        )

        with get_db() as conn:
            inc = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            events = conn.execute(
                "SELECT stage FROM agent_events WHERE project_id = ? ORDER BY id ASC",
                (project_id,),
            ).fetchall()

        assert inc["status"] == "escalated"
        step_nodes = [s["node"] for s in json.loads(inc["orchestrator_steps"])]
        assert step_nodes[-1] == "escalate"
        # 1 initial attempt + 3 retries = 4 total generate runs
        assert step_nodes.count("generate") == 4
        assert len(captured_problems) == 4
        # Retries must receive the previous test error feedback
        assert "Previous test failure (retry 1)" in captured_problems[1]
        assert "SyntaxError in calc.py" in captured_problems[1]
        assert [e["stage"] for e in events] == step_nodes + ["notifier"]
    finally:
        if DB_PATH.exists():
            DB_PATH.unlink()
