"""Tests for agents/locator.py (repo clone to temp, file/function/line range, 20-line context)."""

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

BACKEND_DIR = str(Path(__file__).resolve().parent.parent)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from agents.locator import DEFAULT_GITHUB_REPO, locate_error_in_repo


def _create_sample_git_repo() -> Path:
    repo_dir = Path(tempfile.mkdtemp(prefix="war_room_sample_repo_"))
    subprocess.run(["git", "init"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@warroom.dev"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo_dir, check=True)

    # Create a 35-line Python file so we can verify an exact 20-line window
    app_dir = repo_dir / "src"
    app_dir.mkdir(parents=True)
    lines = ["# header comment\n"] * 10
    lines.append("def calculate_discount(price, count):\n")
    lines.extend(["    x = price * 1\n"] * 8)
    lines.append("    return price / count\n")  # line 20
    lines.extend(["    # trailing line\n"] * 15)
    (app_dir / "billing.py").write_text("".join(lines), encoding="utf-8")

    subprocess.run(["git", "add", "."], cwd=repo_dir, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo_dir, check=True, capture_output=True)
    return repo_dir


def test_default_repo_is_build2006x_devmode():
    assert DEFAULT_GITHUB_REPO == "build2006x/DevMode"


def test_locate_error_in_repo_clones_and_returns_20_line_context():
    sample_repo = _create_sample_git_repo()
    try:
        problem_statement = (
            "An unhandled `ZeroDivisionError` (division by zero) occurred in `src/billing.py` "
            "line 20 in `calculate_discount` when count was zero."
        )
        result = locate_error_in_repo(
            problem_statement=problem_statement,
            repo="build2006x/DevMode",
            clone_url_override=str(sample_repo),
        )

        assert result["found"] is True
        assert result["file_path"] == "src/billing.py"
        assert result["function"] == "calculate_discount"
        assert result["error_line"] == 20
        assert result["line_end"] - result["line_start"] + 1 == 20
        context_lines = result["context"].splitlines()
        assert len(context_lines) == 20
        assert ">>" in result["context"]
        assert "return price / count" in result["context"]
    finally:
        shutil.rmtree(sample_repo, ignore_errors=True)
