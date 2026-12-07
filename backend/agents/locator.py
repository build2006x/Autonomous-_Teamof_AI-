"""
Locator Agent for WAR ROOM.

Clones a GitHub repository (default: build2006x/DevMode) into a temporary folder
using GITHUB_TOKEN, uses the problem statement to find the matching file,
function, and line range, and returns the file path plus 20 lines of context
around the error.
"""

import ast
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

BACKEND_ROOT = str(Path(__file__).resolve().parent.parent)
if BACKEND_ROOT not in sys.path:
    sys.path.insert(0, BACKEND_ROOT)

from pipeline.redact import redact_text  # noqa: E402

DEFAULT_GITHUB_REPO = os.getenv("GITHUB_REPO", "build2006x/DevMode")
CONTEXT_LINES = 20

_SKIP_DIRS = {
    ".git",
    "node_modules",
    "venv",
    ".venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    ".pytest_cache",
}
_SOURCE_EXTS = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".go",
    ".java",
    ".rb",
    ".rs",
    ".php",
    ".c",
    ".cpp",
    ".h",
    ".cs",
    ".sql",
    ".yaml",
    ".yml",
    ".json",
}

_FILE_HINT_RE = re.compile(r"[`\"']?([A-Za-z0-9_./\-]+\.(?:py|js|jsx|ts|tsx|go|java|rb|rs|php|c|cpp|cs))[`\"']?")
_LINE_HINT_RE = re.compile(r"(?:line\s+|:)(\d{1,6})\b", re.IGNORECASE)
_FUNC_HINT_RE = re.compile(r"(?:in\s+[`\"']?|function\s+[`\"']?|def\s+)([A-Za-z_][A-Za-z0-9_]*)[`\"']?")
_JS_FUNC_DEF_RE = re.compile(
    r"^\s*(?:export\s+)?(?:async\s+)?(?:function\s+([A-Za-z_$][A-Za-z0-9_$]*)|(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?\()"
)


def _load_env_var(name: str) -> Optional[str]:
    val = os.getenv(name)
    if val:
        return val.strip()
    env_path = Path(__file__).resolve().parent.parent / ".env"
    if env_path.is_file():
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            if k.strip() == name:
                return v.strip().strip('"').strip("'")
    return None


def get_github_token(override_token: Optional[str] = None) -> Optional[str]:
    return (override_token.strip() if override_token else None) or _load_env_var("GITHUB_TOKEN")


def clone_repo_to_temp(
    repo: str = DEFAULT_GITHUB_REPO,
    github_token: Optional[str] = None,
    clone_url_override: Optional[str] = None,
) -> Path:
    """Shallow-clone the repository into a fresh temp folder using GITHUB_TOKEN."""
    token = get_github_token(github_token)
    temp_dir = Path(tempfile.mkdtemp(prefix="war_room_locator_"))

    if clone_url_override:
        url = clone_url_override
    elif token:
        url = f"https://x-access-token:{token}@github.com/{repo}.git"
    else:
        url = f"https://github.com/{repo}.git"

    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"

    proc = subprocess.run(
        ["git", "clone", "--depth", "1", url, str(temp_dir)],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )
    if proc.returncode != 0:
        shutil.rmtree(temp_dir, ignore_errors=True)
        # Redact any token from stderr before raising
        safe_err = redact_text(proc.stderr.strip())
        raise RuntimeError(f"Failed to clone {repo}: {safe_err[:240]}")
    return temp_dir


def _extract_hints(
    problem_statement: str,
    hint_file_path: Optional[str] = None,
    hint_line_number: Optional[int] = None,
) -> Dict[str, Any]:
    files = _FILE_HINT_RE.findall(problem_statement or "")
    if hint_file_path and hint_file_path not in files:
        files.insert(0, hint_file_path)

    line_number = hint_line_number
    if line_number is None:
        m = _LINE_HINT_RE.search(problem_statement or "")
        if m:
            line_number = int(m.group(1))

    funcs = _FUNC_HINT_RE.findall(problem_statement or "")
    # Extract meaningful identifier keywords (>3 chars)
    stop_words = {
        "that", "this", "with", "from", "line", "error", "exception", "occurred",
        "deployed", "application", "returning", "http", "stack", "trace", "originating",
        "indicates", "runtime", "failure", "code", "path", "requires", "input",
        "validation", "defensive", "handling", "restore", "service", "stability",
    }
    tokens = [
        t for t in re.findall(r"[A-Za-z_][A-Za-z0-9_]{3,}", problem_statement or "")
        if t.lower() not in stop_words
    ]
    return {
        "files": [f.lstrip("./") for f in files],
        "line_number": line_number,
        "functions": funcs,
        "keywords": list(dict.fromkeys(tokens))[:15],
    }


def _find_enclosing_function(file_path: str, content: str, target_line: int) -> Tuple[Optional[str], int, int]:
    """Return (function_name, func_start_line, func_end_line) enclosing target_line."""
    lines = content.splitlines()
    if not lines:
        return None, 1, 1

    if file_path.endswith(".py"):
        try:
            tree = ast.parse(content)
            best: Optional[Tuple[str, int, int]] = None
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    start = getattr(node, "lineno", 1)
                    end = getattr(node, "end_lineno", start)
                    if start <= target_line <= end:
                        if best is None or (end - start) < (best[2] - best[1]):
                            best = (node.name, start, end)
            if best:
                return best
        except SyntaxError:
            pass

    # Generic fallback for JS/TS/Python/other languages: scan upwards for nearest function def
    for idx in range(min(target_line, len(lines)) - 1, -1, -1):
        ln = lines[idx]
        py_def = re.match(r"^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", ln)
        if py_def:
            return py_def.group(1), idx + 1, min(len(lines), idx + CONTEXT_LINES)
        js_def = _JS_FUNC_DEF_RE.match(ln)
        if js_def:
            fn = js_def.group(1) or js_def.group(2)
            return fn, idx + 1, min(len(lines), idx + CONTEXT_LINES)

    return None, max(1, target_line - 10), min(len(lines), target_line + 9)


def _extract_context_window(content: str, target_line: int, window_size: int = CONTEXT_LINES) -> Dict[str, Any]:
    """Return exactly up to `window_size` (20) lines of numbered context centered around target_line."""
    lines = content.splitlines()
    total = len(lines)
    if total == 0:
        return {"line_start": 1, "line_end": 1, "context": ""}

    clamped_target = max(1, min(total, target_line))
    half = window_size // 2
    start = max(1, clamped_target - half)
    end = min(total, start + window_size - 1)
    # Shift start back if we hit EOF so we still get up to 20 lines when available
    if (end - start + 1) < window_size:
        start = max(1, end - window_size + 1)

    formatted = [
        f"{ln_no:>4} {'>>' if ln_no == clamped_target else '  '} {lines[ln_no - 1]}"
        for ln_no in range(start, end + 1)
    ]
    return {
        "line_start": start,
        "line_end": end,
        "context": redact_text("\n".join(formatted)),
    }


def locate_in_files(
    problem_statement: str,
    files: List[Dict[str, str]],
    hint_file_path: Optional[str] = None,
    hint_line_number: Optional[int] = None,
) -> Dict[str, Any]:
    """Locate the target file, function, line range, and 20-line context from a list of {path, content} dicts."""
    hints = _extract_hints(problem_statement, hint_file_path, hint_line_number)
    if not files:
        return {
            "found": False,
            "file_path": hints["files"][0] if hints["files"] else None,
            "function": hints["functions"][0] if hints["functions"] else None,
            "error_line": hints["line_number"],
            "line_start": None,
            "line_end": None,
            "context": "",
            "file_content": "",
        }

    best_file: Optional[Dict[str, str]] = None
    best_score = -1

    for f in files:
        fpath = f.get("path", "")
        content = f.get("content", "")
        score = 0

        for hf in hints["files"]:
            if fpath == hf:
                score += 100
            elif fpath.endswith(f"/{hf}") or fpath.endswith(hf):
                score += 80
            elif os.path.basename(fpath) == os.path.basename(hf):
                score += 45

        for fn in hints["functions"]:
            if re.search(rf"\b{re.escape(fn)}\b", content):
                score += 35

        for kw in hints["keywords"]:
            if kw in content:
                score += 5

        if score > best_score:
            best_score = score
            best_file = f

    chosen = best_file or files[0]
    fpath = chosen["path"]
    content = chosen.get("content", "")
    lines = content.splitlines()

    # Determine target line
    target_line = hints["line_number"]
    if target_line is None:
        # Try finding the hinted function definition line
        for fn in hints["functions"]:
            for idx, ln in enumerate(lines, start=1):
                if re.search(rf"\b(?:def|function)\s+{re.escape(fn)}\b|\b{re.escape(fn)}\s*=", ln):
                    target_line = idx
                    break
            if target_line is not None:
                break

    if target_line is None:
        # Fallback: first line matching a keyword
        for kw in hints["keywords"]:
            for idx, ln in enumerate(lines, start=1):
                if kw in ln:
                    target_line = idx
                    break
            if target_line is not None:
                break

    if target_line is None:
        target_line = 1

    func_name, _, _ = _find_enclosing_function(fpath, content, target_line)
    window = _extract_context_window(content, target_line, CONTEXT_LINES)

    return {
        "found": True,
        "file_path": fpath,
        "function": func_name or (hints["functions"][0] if hints["functions"] else None),
        "error_line": target_line,
        "line_start": window["line_start"],
        "line_end": window["line_end"],
        "context": window["context"],
        "file_content": content,
    }


def _collect_repo_source_files(repo_dir: Path, max_files: int = 300) -> List[Dict[str, str]]:
    collected: List[Dict[str, str]] = []
    for root, dirs, filenames in os.walk(repo_dir):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for fname in filenames:
            p = Path(root) / fname
            if p.suffix.lower() not in _SOURCE_EXTS:
                continue
            try:
                if p.stat().st_size > 200_000:
                    continue
                rel = p.relative_to(repo_dir).as_posix()
                text = p.read_text(encoding="utf-8", errors="replace")
                collected.append({"path": rel, "content": text})
                if len(collected) >= max_files:
                    return collected
            except OSError:
                continue
    return collected


def locate_error_in_repo(
    problem_statement: str,
    repo: str = DEFAULT_GITHUB_REPO,
    github_token: Optional[str] = None,
    hint_file_path: Optional[str] = None,
    hint_line_number: Optional[int] = None,
    clone_url_override: Optional[str] = None,
) -> Dict[str, Any]:
    """Clone repo into a temp folder using GITHUB_TOKEN, locate file/function/line range, and return 20-line context."""
    temp_dir = clone_repo_to_temp(
        repo=repo,
        github_token=github_token,
        clone_url_override=clone_url_override,
    )
    try:
        files = _collect_repo_source_files(temp_dir)
        result = locate_in_files(
            problem_statement=problem_statement,
            files=files,
            hint_file_path=hint_file_path,
            hint_line_number=hint_line_number,
        )
        result["repo"] = repo
        return result
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
