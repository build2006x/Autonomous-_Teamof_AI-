"""
Isolated Docker Sandbox Runner for WAR ROOM.

Copies the repository into a fresh Docker container (never writing to the live
repo or live app), applies the unified diff with `git apply`, and runs `pytest`.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

BACKEND_ROOT = str(Path(__file__).resolve().parent.parent)
if BACKEND_ROOT not in sys.path:
    sys.path.insert(0, BACKEND_ROOT)

from pipeline.redact import redact_text  # noqa: E402

DEFAULT_DOCKER_IMAGE = os.getenv("WAR_ROOM_SANDBOX_IMAGE", "war-room-sandbox")

_FAILED_NODE_RE = re.compile(r"^FAILED\s+([^\s]+)", re.MULTILINE)
_PASSED_COUNT_RE = re.compile(r"(\d+)\s+passed")
_FAILED_COUNT_RE = re.compile(r"(\d+)\s+failed")
_ERROR_COUNT_RE = re.compile(r"(\d+)\s+error")


def is_docker_available() -> bool:
    """Return True if the Docker CLI and daemon are reachable."""
    if not shutil.which("docker"):
        return False
    try:
        proc = subprocess.run(
            ["docker", "info"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return proc.returncode == 0
    except Exception:
        return False


def _build_regression_test_source(
    file_path: Optional[str],
    function_name: Optional[str],
    problem_statement: str = "",
) -> Optional[str]:
    """Generate an ephemeral pytest regression & business-rule smoke test inside the sandbox only."""
    if not file_path or not file_path.endswith(".py"):
        return None
    lower = (problem_statement or "").lower()
    mod_path = file_path.lstrip("./")
    fn = function_name or ""

    lines = [
        "import importlib.util, inspect, pathlib",
        "",
        f"TARGET = pathlib.Path({mod_path!r})",
        "",
        "def _load_target():",
        "    assert TARGET.exists(), f'Patched file missing: {TARGET}'",
        "    spec = importlib.util.spec_from_file_location('war_room_target', TARGET)",
        "    mod = importlib.util.module_from_spec(spec)",
        "    spec.loader.exec_module(mod)",
        "    return mod",
        "",
        "def test_war_room_patched_module_imports_cleanly():",
        "    mod = _load_target()",
        "    assert mod is not None",
    ]

    if fn:
        lines.extend(
            [
                "",
                f"def test_war_room_regression_{fn}():",
                "    mod = _load_target()",
                f"    fn = getattr(mod, {fn!r}, None)",
                "    if fn is None:",
                "        return",
                "    sig = inspect.signature(fn)",
                "    params = [p for p in sig.parameters.values() if p.default is inspect.Parameter.empty and p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)]",
            ]
        )
        if "zerodivisionerror" in lower or "division by zero" in lower:
            lines.extend(
                [
                    "    if len(params) == 2:",
                    "        assert fn(10, 2) == 5",
                    "        res = fn(10, 0)",
                    "        assert res is not None",
                ]
            )
        elif "keyerror" in lower:
            lines.extend(
                [
                    "    if len(params) == 1:",
                    "        fn({})",
                ]
            )
        elif "indexerror" in lower or "out of range" in lower:
            lines.extend(
                [
                    "    if len(params) == 1:",
                    "        fn([])",
                ]
            )
        elif "attributeerror" in lower or "nonetype" in lower:
            lines.extend(
                [
                    "    if len(params) == 1:",
                    "        fn(None)",
                ]
            )
        else:
            lines.append("    assert callable(fn)")

    return "\n".join(lines) + "\n"


def parse_pytest_output(
    stdout: str,
    stderr: str,
    exit_code: int,
    git_apply_ok: bool = True,
    execution_mode: str = "docker",
    require_tests: bool = True,
) -> Dict[str, Any]:
    """Parse pytest output into pass/fail status, counts, and exact failing test names."""
    combined = f"{stdout}\n{stderr}".strip()
    safe_output = redact_text(combined)

    failing_tests = list(dict.fromkeys(_FAILED_NODE_RE.findall(safe_output)))

    passed_m = _PASSED_COUNT_RE.search(safe_output)
    failed_m = _FAILED_COUNT_RE.search(safe_output)
    error_m = _ERROR_COUNT_RE.search(safe_output)

    tests_passed = int(passed_m.group(1)) if passed_m else 0
    tests_failed = int(failed_m.group(1)) if failed_m else len(failing_tests)
    tests_errors = int(error_m.group(1)) if error_m else 0
    tests_run = tests_passed + tests_failed + tests_errors

    if not git_apply_ok:
        is_pass = False
        regression_check = "git apply failed in sandbox"
    elif exit_code == 0 and (tests_passed > 0 or not require_tests):
        is_pass = True
        regression_check = f"All {tests_passed} test(s) passed (existing + regression checks)"
    elif exit_code == 5 and not require_tests and tests_failed == 0 and tests_errors == 0:
        is_pass = True
        regression_check = "Patch applied cleanly (no pytest tests found in repo)"
    elif exit_code == 5 and require_tests:
        is_pass = False
        regression_check = "No tests were collected/executed in sandbox (regression check failed)"
    else:
        is_pass = False
        if failing_tests:
            regression_check = f"{len(failing_tests)} failing test(s): {', '.join(failing_tests[:5])}"
        else:
            regression_check = f"Sandbox pytest exited with code {exit_code}"

    log_lines = [ln for ln in safe_output.splitlines() if ln.strip()][-40:]
    return {
        "status": "pass" if is_pass else "fail",
        "passed": is_pass,
        "git_apply_ok": git_apply_ok,
        "exit_code": exit_code,
        "tests_run": tests_run,
        "tests_passed": tests_passed,
        "tests_failed": tests_failed,
        "failing_tests": failing_tests,
        "regression_check": regression_check,
        "execution_mode": execution_mode,
        "logs": log_lines,
    }


def _stage_repo_copy(
    repo_path: Path,
    unified_diff: str,
    regression_test_code: Optional[str] = None,
) -> tuple[Path, Path, Path]:
    """Copy repo into a fresh temporary directory so the live repo is NEVER touched."""
    staging_root = Path(tempfile.mkdtemp(prefix="war_room_sandbox_stage_"))
    staged_repo = staging_root / "repo"
    shutil.copytree(
        repo_path,
        staged_repo,
        symlinks=True,
        ignore=shutil.ignore_patterns("venv", ".venv", "node_modules", "__pycache__", ".pytest_cache"),
    )
    if regression_test_code:
        (staged_repo / "test_war_room_regression.py").write_text(regression_test_code, encoding="utf-8")
    patch_file = staging_root / "patch.diff"
    patch_text = unified_diff or ""
    if patch_text and not patch_text.endswith("\n"):
        patch_text += "\n"
    patch_file.write_text(patch_text, encoding="utf-8")
    return staging_root, staged_repo, patch_file


def run_in_docker_sandbox(
    repo_path: Path,
    unified_diff: str,
    docker_image: str = DEFAULT_DOCKER_IMAGE,
    timeout_seconds: int = 120,
    regression_test_code: Optional[str] = None,
) -> Dict[str, Any]:
    """Copy repo into a fresh Docker container (no network, no host bind mount), run git apply + pytest."""
    staging_root, staged_repo, patch_file = _stage_repo_copy(
        Path(repo_path), unified_diff, regression_test_code=regression_test_code
    )
    container_id: Optional[str] = None
    try:
        # 1. Create a fresh isolated container with no network access
        create_cmd = [
            "docker",
            "create",
            "--network",
            "none",
            "-w",
            "/workspace",
            docker_image,
            "sh",
            "-c",
            "git apply /tmp/patch.diff && pytest -q",
        ]
        create_proc = subprocess.run(create_cmd, capture_output=True, text=True, timeout=30)
        if create_proc.returncode != 0:
            raise RuntimeError(f"docker create failed: {redact_text(create_proc.stderr.strip())}")
        container_id = create_proc.stdout.strip()

        # 2. Copy the staged repo and patch file INTO the fresh container
        cp_repo = subprocess.run(
            ["docker", "cp", f"{staged_repo}/.", f"{container_id}:/workspace"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if cp_repo.returncode != 0:
            raise RuntimeError(f"docker cp repo failed: {redact_text(cp_repo.stderr.strip())}")

        cp_patch = subprocess.run(
            ["docker", "cp", str(patch_file), f"{container_id}:/tmp/patch.diff"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if cp_patch.returncode != 0:
            raise RuntimeError(f"docker cp patch failed: {redact_text(cp_patch.stderr.strip())}")

        # 3. Start container and wait for `git apply && pytest` output
        run_proc = subprocess.run(
            ["docker", "start", "-a", container_id],
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
        combined_err = run_proc.stderr or ""
        git_apply_failed = (
            "patch failed" in combined_err.lower()
            or "error: patch" in combined_err.lower()
            or "corrupt patch" in combined_err.lower()
        )
        return parse_pytest_output(
            stdout=run_proc.stdout,
            stderr=run_proc.stderr,
            exit_code=run_proc.returncode,
            git_apply_ok=not git_apply_failed,
            execution_mode="docker",
        )
    finally:
        if container_id:
            subprocess.run(
                ["docker", "rm", "-f", container_id],
                capture_output=True,
                text=True,
                timeout=15,
            )
        shutil.rmtree(staging_root, ignore_errors=True)


def run_isolated_temp_sandbox(
    repo_path: Path,
    unified_diff: str,
    timeout_seconds: int = 60,
    regression_test_code: Optional[str] = None,
) -> Dict[str, Any]:
    """Run git apply + pytest in an isolated temp copy (never touching the live repo)."""
    staging_root, staged_repo, patch_file = _stage_repo_copy(
        Path(repo_path), unified_diff, regression_test_code=regression_test_code
    )
    try:
        if unified_diff and unified_diff.strip():
            apply_proc = subprocess.run(
                ["git", "apply", str(patch_file)],
                cwd=staged_repo,
                capture_output=True,
                text=True,
                timeout=20,
            )
            if apply_proc.returncode != 0:
                return parse_pytest_output(
                    stdout=apply_proc.stdout,
                    stderr=apply_proc.stderr,
                    exit_code=apply_proc.returncode,
                    git_apply_ok=False,
                    execution_mode="isolated_temp",
                )

        pytest_proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-q"],
            cwd=staged_repo,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
        return parse_pytest_output(
            stdout=pytest_proc.stdout,
            stderr=pytest_proc.stderr,
            exit_code=pytest_proc.returncode,
            git_apply_ok=True,
            execution_mode="isolated_temp",
        )
    finally:
        shutil.rmtree(staging_root, ignore_errors=True)


def run_sandbox_tests(
    repo_path: Path,
    unified_diff: str,
    docker_image: str = DEFAULT_DOCKER_IMAGE,
    allow_local_fallback: bool = True,
    file_path: Optional[str] = None,
    function_name: Optional[str] = None,
    problem_statement: str = "",
) -> Dict[str, Any]:
    """Run patch verification + regression checks in a fresh Docker container (or isolated temp copy)."""
    reg_test = _build_regression_test_source(file_path, function_name, problem_statement)
    if is_docker_available():
        try:
            docker_res = run_in_docker_sandbox(
                repo_path=Path(repo_path),
                unified_diff=unified_diff,
                docker_image=docker_image,
                regression_test_code=reg_test,
            )
            if docker_res.get("exit_code") != 127 or not allow_local_fallback:
                return docker_res
        except Exception:
            if not allow_local_fallback:
                raise
    if allow_local_fallback:
        return run_isolated_temp_sandbox(
            repo_path=Path(repo_path),
            unified_diff=unified_diff,
            regression_test_code=reg_test,
        )
    return {
        "status": "fail",
        "passed": False,
        "git_apply_ok": False,
        "exit_code": 1,
        "tests_run": 0,
        "tests_passed": 0,
        "tests_failed": 0,
        "failing_tests": [],
        "regression_check": "Docker daemon is not available",
        "execution_mode": "docker",
        "logs": ["[sandbox] Docker daemon is not running or docker CLI is missing."],
    }
