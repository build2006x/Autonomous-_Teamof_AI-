"""
Agent 4 — Tester Agent for WAR ROOM.

Reads the sandbox execution result (Docker container `git apply` + `pytest`)
and returns a clear pass/fail verdict along with any failing test names.
Never writes to the live repo or the live app.
"""

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

BACKEND_ROOT = str(Path(__file__).resolve().parent.parent)
if BACKEND_ROOT not in sys.path:
    sys.path.insert(0, BACKEND_ROOT)

import incident_analyzer  # noqa: E402
import sandbox  # noqa: E402


def evaluate_sandbox_result(raw_result: Dict[str, Any]) -> Dict[str, Any]:
    """Agent 4: Read a sandbox result dict and return pass/fail with failing test names."""
    passed = bool(raw_result.get("passed"))
    failing_tests: List[str] = list(raw_result.get("failing_tests") or [])
    status = "pass" if passed and not failing_tests else "fail"
    return {
        "status": status,
        "passed": status == "pass",
        "failing_tests": failing_tests,
        "tests_run": int(raw_result.get("tests_run", 0)),
        "tests_passed": int(raw_result.get("tests_passed", 0)),
        "tests_failed": int(raw_result.get("tests_failed", len(failing_tests))),
        "git_apply_ok": bool(raw_result.get("git_apply_ok", True)),
        "regression_check": raw_result.get("regression_check")
        or ("All tests passed" if status == "pass" else f"Failing tests: {', '.join(failing_tests)}"),
        "execution_mode": raw_result.get("execution_mode", "docker"),
        "logs": list(raw_result.get("logs") or []),
    }


def run_agent4_tester(
    patch: Dict[str, Any],
    repo_path: Optional[Path] = None,
    problem_statement: str = "",
) -> Dict[str, Any]:
    """Run sandbox testing (Docker container + regression test when repo_path is available) and return Agent 4 verdict."""
    unified_diff = patch.get("unified_diff") or patch.get("diff") or ""
    if repo_path and Path(repo_path).exists():
        raw = sandbox.run_sandbox_tests(
            repo_path=Path(repo_path),
            unified_diff=unified_diff,
            file_path=patch.get("file_path"),
            function_name=patch.get("function_name"),
            problem_statement=problem_statement,
        )
        return evaluate_sandbox_result(raw)

    # Fallback isolated syntax/compile check when only in-memory snippet is available
    raw = incident_analyzer._run_sandbox_verification(patch)
    return evaluate_sandbox_result(
        {
            **raw,
            "failing_tests": [] if raw.get("passed") else ["sandbox_syntax_check"],
            "execution_mode": "isolated_temp",
        }
    )
