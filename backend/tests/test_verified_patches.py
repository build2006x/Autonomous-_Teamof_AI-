"""Tests for verified_patches fingerprint cache and straight-to-sandbox bypass."""

import json
import sys
from pathlib import Path

BACKEND_DIR = str(Path(__file__).resolve().parent.parent)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from pipeline import orchestrator
from app.database import (
    DB_PATH,
    compute_patch_fingerprint,
    ensure_project_for_user,
    get_db,
    init_db,
    utc_now_iso,
)


SAMPLE_CODE = "def divide(a, b):\n    return a / b\n"


def _make_incident_args(project_id: int):
    return {
        "project_id": project_id,
        "app_url": "https://demo.warroom.dev",
        "health_check": {"status_code": 500, "latency_ms": 200, "error_message": "HTTP 500"},
        "sentry_data": {
            "fetched": True,
            "error_title": "ZeroDivisionError: division by zero",
            "file_path": "app/calc.py",
            "line_number": 2,
            "stack_trace": '  File "app/calc.py", line 2, in divide\nZeroDivisionError: division by zero',
            "issues": [
                {
                    "title": "ZeroDivisionError: division by zero",
                    "culprit": "app/calc.py",
                    "exceptions": [
                        {
                            "type": "ZeroDivisionError",
                            "value": "division by zero",
                            "frames": [{"filename": "app/calc.py", "function": "divide", "lineNo": 2, "inApp": True}],
                        }
                    ],
                }
            ],
        },
        "repo_files": [{"path": "app/calc.py", "content": SAMPLE_CODE}],
    }


def test_verified_patch_saved_on_pass_and_skips_generator_on_repeat():
    if DB_PATH.exists():
        DB_PATH.unlink()
    init_db()
    try:
        with get_db() as conn:
            cur = conn.execute(
                "INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                ("Cache Dev", "cache@warroom.dev", "hash", utc_now_iso()),
            )
            proj = ensure_project_for_user(conn, int(cur.lastrowid))
            project_id = int(proj["id"])

        # Run 1: Cache miss -> runs full path including `generate`, saves diff to `verified_patches`
        inc1 = orchestrator.run_incident_orchestrator(**_make_incident_args(project_id))
        fp = compute_patch_fingerprint("ZeroDivisionError", "app/calc.py", 2)

        with get_db() as conn:
            row1 = conn.execute("SELECT * FROM incidents WHERE id = ?", (inc1,)).fetchone()
            vp = conn.execute("SELECT * FROM verified_patches WHERE fingerprint = ?", (fp,)).fetchone()

        assert row1["status"] == "pending_approval"
        assert [s["node"] for s in json.loads(row1["orchestrator_steps"])] == [
            "understand",
            "locate",
            "generate",
            "test",
            "gate",
            "notify",
        ]
        assert vp is not None
        assert vp["exception_type"] == "ZeroDivisionError"
        assert vp["file_path"] == "app/calc.py"
        assert vp["line_number"] == 2
        assert "--- a/app/calc.py" in vp["unified_diff"]

        # Run 2: Same (exception_type, file, line) -> cache HIT before generate -> goes straight to `test`
        inc2 = orchestrator.run_incident_orchestrator(**_make_incident_args(project_id))
        with get_db() as conn:
            row2 = conn.execute("SELECT * FROM incidents WHERE id = ?", (inc2,)).fetchone()
            vp2 = conn.execute("SELECT * FROM verified_patches WHERE fingerprint = ?", (fp,)).fetchone()

        assert row2["status"] == "pending_approval"
        steps2 = [s["node"] for s in json.loads(row2["orchestrator_steps"])]
        assert steps2 == ["understand", "locate", "test", "gate", "notify"]
        assert "generate" not in steps2
        assert vp2["hit_count"] == 1
    finally:
        if DB_PATH.exists():
            DB_PATH.unlink()
