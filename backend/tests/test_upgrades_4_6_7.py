"""Tests for Audit Items #4 (messy names + code context), #6 (llm_diff apply + medium fixes), #7 (sandbox regression tests)."""

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

BACKEND_DIR = str(Path(__file__).resolve().parent.parent)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from agents import generator, understander
from pipeline import sandbox


def test_understander_analyzes_messy_function_name_with_related_code():
    messy_code = (
        'SECRET_KEY = "ghp_' + "1234567890abcdef" * 2 + 'abcd"\n'
        "def fn_x9(p, q):\n"
        "    rate = p['discount']\n"
        "    return rate / q\n"
    )
    trace = '  File "app/x.py", line 4, in fn_x9\nZeroDivisionError: division by zero'
    ctx = understander.build_related_code_context([{"path": "app/x.py", "content": messy_code}], "app/x.py")
    assert "ghp_" not in ctx
    res = understander.understand_stack_trace(trace, code_context=ctx)
    assert "fn_x9" in res["problem_statement"]
    assert "numeric division" in res["problem_statement"]
    assert res["confidence"] >= 0.9


def test_generator_applies_llm_diff_and_rejects_unrelated_edits(monkeypatch):
    source = (
        "def unrelated_fn(x):\n"
        "    return x + 1\n\n"
        "def messy_calc(a, b):\n"
        "    return a / b\n"
    )
    valid_llm_diff = (
        "--- a/app/calc.py\n"
        "+++ b/app/calc.py\n"
        "@@ -4,2 +4,4 @@\n"
        " def messy_calc(a, b):\n"
        "+    if b == 0:\n"
        "+        return 0.0\n"
        "     return a / b\n"
    )
    monkeypatch.setattr(generator, "_call_llm_for_diff", lambda *a, **kw: valid_llm_diff)
    patch = generator.generate_patch(
        problem_statement="ZeroDivisionError in messy_calc",
        code_snippet=source,
        file_path="app/calc.py",
        function_name="messy_calc",
        error_line=5,
        full_file_content=source,
    )
    assert "return 0.0" in patch["new_content"]
    assert "def unrelated_fn(x):\n    return x + 1" in patch["new_content"]

    # Out-of-scope diff touching unrelated_fn must be rejected by apply_unified_diff
    bad_diff = (
        "--- a/app/calc.py\n"
        "+++ b/app/calc.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def unrelated_fn(x):\n"
        "-    return x + 1\n"
        "+    return x + 999\n"
    )
    assert generator.apply_unified_diff(source, bad_diff, allowed_span=(4, 5)) is None


def test_generator_handles_medium_level_errors(monkeypatch):
    monkeypatch.setattr(generator, "_call_llm_for_diff", lambda *a, **kw: None)

    # AttributeError / NoneType
    attr_src = "def keep():\n    return 1\n\ndef get_email(user):\n    return user.email\n"
    p1 = generator.generate_patch(
        problem_statement="AttributeError: 'NoneType' object has no attribute 'email'",
        code_snippet=attr_src,
        file_path="app/u.py",
        function_name="get_email",
        full_file_content=attr_src,
    )
    assert "if user is None:" in p1["new_content"]
    assert "def keep():\n    return 1" in p1["new_content"]

    # IndexError
    idx_src = "def first_item(items):\n    return items[0]\n"
    p2 = generator.generate_patch(
        problem_statement="IndexError: list index out of range in first_item",
        code_snippet=idx_src,
        file_path="app/i.py",
        function_name="first_item",
        full_file_content=idx_src,
    )
    assert "len(items)" in p2["new_content"]


def test_sandbox_runs_generated_regression_test_and_fails_on_zero_tests():
    # Exit code 5 (no tests collected) must FAIL when require_tests=True
    empty_res = sandbox.parse_pytest_output("no tests ran in 0.01s", "", exit_code=5, require_tests=True)
    assert empty_res["passed"] is False
    assert empty_res["status"] == "fail"

    # Repo with ZERO existing tests: sandbox injects ephemeral regression test and passes on fixed diff
    repo = Path(tempfile.mkdtemp(prefix="war_room_notests_repo_"))
    try:
        subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "dev@warroom.io"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.name", "Dev"], cwd=repo, check=True)
        orig = "def fn_x9(a, b):\n    return a / b\n"
        (repo / "calc.py").write_text(orig, encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

        diff = (
            "--- a/calc.py\n"
            "+++ b/calc.py\n"
            "@@ -1,2 +1,4 @@\n"
            " def fn_x9(a, b):\n"
            "+    if b == 0:\n"
            "+        return 0\n"
            "     return a / b\n"
        )
        res = sandbox.run_sandbox_tests(
            repo_path=repo,
            unified_diff=diff,
            file_path="calc.py",
            function_name="fn_x9",
            problem_statement="ZeroDivisionError: division by zero in fn_x9",
        )
        assert res["passed"] is True
        assert res["tests_passed"] >= 2
        # Live repo must NOT have the ephemeral regression test or modified calc.py
        assert not (repo / "test_war_room_regression.py").exists()
        assert (repo / "calc.py").read_text(encoding="utf-8") == orig
    finally:
        shutil.rmtree(repo, ignore_errors=True)
