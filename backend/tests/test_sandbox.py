"""Tests for sandbox.py and Agent 4 (agents/tester.py)."""

import difflib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

BACKEND_DIR = str(Path(__file__).resolve().parent.parent)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from pipeline import sandbox
from agents.tester import evaluate_sandbox_result, run_agent4_tester


def _make_git_repo_with_tests() -> Path:
    repo = Path(tempfile.mkdtemp(prefix="war_room_live_repo_"))
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "dev@warroom.io"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Dev"], cwd=repo, check=True)

    (repo / "calc.py").write_text("def divide(a, b):\n    return a / b\n", encoding="utf-8")
    (repo / "test_calc.py").write_text(
        "from calc import divide\n\n"
        "def test_divide_normal():\n"
        "    assert divide(10, 2) == 5\n\n"
        "def test_divide_zero():\n"
        "    assert divide(10, 0) == 0\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "initial"], cwd=repo, check=True, capture_output=True)
    return repo


def _diff_for(old: str, new: str, path: str) -> str:
    return (
        "\n".join(
            difflib.unified_diff(
                old.splitlines(),
                new.splitlines(),
                fromfile=f"a/{path}",
                tofile=f"b/{path}",
                lineterm="",
            )
        )
        + "\n"
    )


def test_parse_pytest_output_extracts_failing_test_names():
    raw_stdout = (
        "F.\n"
        "=================================== FAILURES ===================================\n"
        "FAILED test_calc.py::test_divide_zero - ZeroDivisionError: division by zero\n"
        "FAILED test_auth.py::test_expired_token - AssertionError\n"
        "2 failed, 3 passed in 0.14s\n"
    )
    res = sandbox.parse_pytest_output(raw_stdout, "", exit_code=1, git_apply_ok=True)
    verdict = evaluate_sandbox_result(res)
    assert verdict["status"] == "fail"
    assert verdict["passed"] is False
    assert verdict["failing_tests"] == [
        "test_calc.py::test_divide_zero",
        "test_auth.py::test_expired_token",
    ]
    assert verdict["tests_passed"] == 3
    assert verdict["tests_failed"] == 2


def test_docker_sandbox_invocation_copies_repo_and_cleans_container(monkeypatch):
    repo = _make_git_repo_with_tests()
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[:2] == ["docker", "create"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="cid_12345\n", stderr="")
        if cmd[:2] == ["docker", "cp"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if cmd[:2] == ["docker", "start"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="2 passed in 0.05s\n", stderr="")
        if cmd[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="cid_12345\n", stderr="")
        raise AssertionError(f"Unexpected command: {cmd}")

    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)
    try:
        res = sandbox.run_in_docker_sandbox(repo, "--- a/calc.py\n+++ b/calc.py\n")
        assert res["status"] == "pass"
        assert res["passed"] is True
        assert res["execution_mode"] == "docker"
        assert any(c[:3] == ["docker", "create", "--network"] and "none" in c for c in calls)
        assert any(c[:2] == ["docker", "cp"] and "cid_12345:/workspace" in c for c in calls)
        assert any(c[:3] == ["docker", "start", "-a"] for c in calls)
        assert any(c[:3] == ["docker", "rm", "-f"] for c in calls)
    finally:
        shutil.rmtree(repo, ignore_errors=True)


def test_agent4_runs_git_apply_and_pytest_without_touching_live_repo():
    live_repo = _make_git_repo_with_tests()
    original_calc = (live_repo / "calc.py").read_text(encoding="utf-8")
    try:
        # 1. Passing patch
        good_new = "def divide(a, b):\n    if b == 0:\n        return 0\n    return a / b\n"
        good_diff = _diff_for(original_calc, good_new, "calc.py")
        pass_verdict = run_agent4_tester({"unified_diff": good_diff}, repo_path=live_repo)
        assert pass_verdict["status"] == "pass"
        assert pass_verdict["passed"] is True
        assert pass_verdict["failing_tests"] == []
        assert pass_verdict["tests_passed"] == 2

        # 2. Failing patch
        bad_new = "def divide(a, b):\n    if b == 0:\n        return 999\n    return a / b\n"
        bad_diff = _diff_for(original_calc, bad_new, "calc.py")
        fail_verdict = run_agent4_tester({"unified_diff": bad_diff}, repo_path=live_repo)
        assert fail_verdict["status"] == "fail"
        assert fail_verdict["passed"] is False
        assert "test_calc.py::test_divide_zero" in fail_verdict["failing_tests"]

        # 3. Verify the live repo was NEVER modified
        assert (live_repo / "calc.py").read_text(encoding="utf-8") == original_calc
        status = subprocess.run(["git", "status", "--porcelain"], cwd=live_repo, capture_output=True, text=True)
        assert status.stdout.strip() == ""
    finally:
        shutil.rmtree(live_repo, ignore_errors=True)
