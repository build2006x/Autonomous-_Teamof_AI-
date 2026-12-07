"""Tests for agents/generator.py (unified diff only, scoped to located function, saved to patches table)."""

import sys
from pathlib import Path

BACKEND_DIR = str(Path(__file__).resolve().parent.parent)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from agents.generator import generate_unified_diff
from pipeline import orchestrator
from app.database import DB_PATH, ensure_project_for_user, get_db, init_db, utc_now_iso


SAMPLE_FILE = """def untouched_helper(x):
    return x + 1


def calculate_discount(price, count):
    return price / count
"""


def test_generator_outputs_unified_diff_only_limited_to_located_function():
    problem = "ZeroDivisionError: division by zero in src/billing.py line 6 in calculate_discount"
    diff = generate_unified_diff(
        problem_statement=problem,
        code_snippet=SAMPLE_FILE,
        file_path="src/billing.py",
        function_name="calculate_discount",
        error_line=6,
        full_file_content=SAMPLE_FILE,
    )

    lines = diff.splitlines()
    assert lines[0] == "--- a/src/billing.py"
    assert lines[1] == "+++ b/src/billing.py"
    assert any(ln.startswith("@@ ") for ln in lines)
    assert any(ln.startswith("+") and "count == 0" in ln for ln in lines)
    # Untouched function must not be modified in the diff
    assert not any(
        (ln.startswith("+") or ln.startswith("-")) and "untouched_helper" in ln
        for ln in lines
    )


def test_orchestrator_saves_patch_to_patches_table():
    if DB_PATH.exists():
        DB_PATH.unlink()
    init_db()
    try:
        with get_db() as conn:
            cur = conn.execute(
                "INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                ("Gen Dev", "gen@warroom.dev", "hash", utc_now_iso()),
            )
            proj = ensure_project_for_user(conn, int(cur.lastrowid))
            project_id = int(proj["id"])

        incident_id = orchestrator.run_incident_orchestrator(
            project_id=project_id,
            app_url="https://demo.app",
            health_check={"status_code": 500, "latency_ms": 210, "error_message": "HTTP 500"},
            sentry_data={
                "fetched": True,
                "error_title": "ZeroDivisionError: division by zero",
                "file_path": "src/billing.py",
                "line_number": 6,
                "stack_trace": '  File "src/billing.py", line 6, in calculate_discount\nZeroDivisionError: division by zero',
                "issues": [],
            },
            repo_files=[{"path": "src/billing.py", "content": SAMPLE_FILE}],
        )

        with get_db() as conn:
            row = conn.execute(
                "SELECT * FROM patches WHERE incident_id = ? ORDER BY id DESC LIMIT 1",
                (incident_id,),
            ).fetchone()

        assert row is not None
        assert row["file_path"] == "src/billing.py"
        assert row["function_name"] == "calculate_discount"
        assert row["unified_diff"].startswith("--- a/src/billing.py")
        assert "count == 0" in row["unified_diff"]
    finally:
        if DB_PATH.exists():
            DB_PATH.unlink()
