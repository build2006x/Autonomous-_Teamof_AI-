"""
Patch Generator Agent for WAR ROOM.

Input: problem statement and code snippet (plus optional file path / function name / full content).
Output: a unified diff ONLY, strictly limited to the located function.

Always redacts inputs via redact.py before any optional LLM call.
"""

import ast
import difflib
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import httpx

BACKEND_ROOT = str(Path(__file__).resolve().parent.parent)
if BACKEND_ROOT not in sys.path:
    sys.path.insert(0, BACKEND_ROOT)

from redact import redact_text  # noqa: E402

_NUMBERED_LINE_RE = re.compile(r"^\s*\d+\s+(?:>>|  )\s?(.*)$")


def _strip_line_numbers(code_snippet: str) -> str:
    """Convert locator's numbered context ('  20 >> return a / b') back to raw code lines."""
    raw_lines: List[str] = []
    for line in (code_snippet or "").splitlines():
        m = _NUMBERED_LINE_RE.match(line)
        raw_lines.append(m.group(1) if m else line)
    return "\n".join(raw_lines)


def _find_python_function_span(
    source: str,
    function_name: Optional[str] = None,
    error_line: Optional[int] = None,
) -> Optional[Tuple[str, int, int]]:
    """Return (func_name, start_line_1based, end_line_1based) for the located Python function."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None

    candidates: List[Tuple[str, int, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = getattr(node, "lineno", 1)
            end = getattr(node, "end_lineno", start)
            candidates.append((node.name, start, end))

    if function_name:
        for name, start, end in candidates:
            if name == function_name:
                return (name, start, end)

    if error_line is not None:
        enclosing = [c for c in candidates if c[1] <= error_line <= c[2]]
        if enclosing:
            enclosing.sort(key=lambda c: c[2] - c[1])
            return enclosing[0]

    return candidates[0] if candidates else None


def _patch_function_lines_python(
    func_lines: List[str],
    problem_statement: str,
    rel_error_idx: Optional[int] = None,
) -> List[str]:
    """Apply a minimal, safe defensive fix strictly inside the located Python function body."""
    if not func_lines:
        return func_lines

    patched = list(func_lines)
    lower_prob = (problem_statement or "").lower()

    # Determine indentation of the function body
    body_start = 1
    while body_start < len(patched) and not patched[body_start].strip():
        body_start += 1
    body_indent = "    "
    if body_start < len(patched):
        leading = len(patched[body_start]) - len(patched[body_start].lstrip(" "))
        body_indent = " " * max(4, leading)

    # Case 1: ZeroDivisionError — add zero-denominator check right before the division line
    if "zerodivisionerror" in lower_prob or "division by zero" in lower_prob:
        target_idx = rel_error_idx if (rel_error_idx is not None and 0 < rel_error_idx < len(patched)) else None
        if target_idx is None:
            for idx in range(body_start, len(patched)):
                if "/" in patched[idx] and not patched[idx].lstrip().startswith("#"):
                    target_idx = idx
                    break
        if target_idx is not None:
            line_text = patched[target_idx]
            indent = " " * (len(line_text) - len(line_text.lstrip(" ")))
            div_match = re.search(r"/\s*([A-Za-z_][A-Za-z0-9_.]*)", line_text)
            denom = div_match.group(1) if div_match else None
            if denom:
                guard = f"{indent}if {denom} == 0:\n{indent}    return 0"
                patched.insert(target_idx, guard)
                return "\n".join(patched).splitlines()

    # Case 2: KeyError — replace direct dict indexing with safe .get() if found
    if "keyerror" in lower_prob:
        for idx in range(body_start, len(patched)):
            m = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\[(['\"][^'\"]+['\"])\]", patched[idx])
            if m and "=" not in patched[idx].split(m.group(0))[1][:2]:
                patched[idx] = patched[idx].replace(m.group(0), f"{m.group(1)}.get({m.group(2)})", 1)
                return patched

    # Case 3: General defensive try/except guard strictly around the function body
    header = patched[:body_start]
    body = patched[body_start:]
    if not body:
        return patched

    indented_body = [f"    {ln}" if ln.strip() else ln for ln in body]
    guarded = (
        header
        + [f"{body_indent}try:"]
        + indented_body
        + [
            f"{body_indent}except Exception as exc:",
            f'{body_indent}    raise RuntimeError(f"Handled failure in located function: {{exc}}") from exc',
        ]
    )
    return guarded


def _patch_function_lines_generic(func_lines: List[str], problem_statement: str) -> List[str]:
    """Minimal guard inside a non-Python function (JS/TS/etc.)."""
    if len(func_lines) < 2:
        return func_lines
    patched = list(func_lines)
    indent = "  "
    if len(patched) > 1:
        lead = len(patched[1]) - len(patched[1].lstrip(" "))
        indent = " " * max(2, lead)
    patched.insert(
        1,
        f"{indent}// WAR ROOM guard: validate inputs before executing ({problem_statement[:60].strip()})",
    )
    return patched


def _extract_unified_diff_only(raw_text: str) -> Optional[str]:
    """Strip any markdown fences or prose and return strictly the unified diff."""
    cleaned = raw_text.strip()
    if "```" in cleaned:
        blocks = re.findall(r"```(?:diff)?\s*\n(.*?)```", cleaned, flags=re.DOTALL)
        if blocks:
            cleaned = blocks[0].strip()
    lines = cleaned.splitlines()
    start_idx = next((i for i, ln in enumerate(lines) if ln.startswith("--- ")), None)
    if start_idx is None:
        return None
    diff_lines = [
        ln
        for ln in lines[start_idx:]
        if ln.startswith(("--- ", "+++ ", "@@ ", "+", "-", " ")) or ln == ""
    ]
    result = "\n".join(diff_lines).strip()
    return result if ("@@ " in result and ("+" in result or "-" in result)) else None


def _call_llm_for_diff(
    redacted_problem: str,
    redacted_snippet: str,
    file_path: str,
    function_name: Optional[str],
) -> Optional[str]:
    """Optionally call OpenAI or Gemini to produce a unified diff only, limited to the located function."""
    openai_key = os.getenv("OPENAI_API_KEY")
    gemini_key = os.getenv("GEMINI_API_KEY")
    if not openai_key and not gemini_key:
        return None

    fn_constraint = f"the function `{function_name}`" if function_name else "the located function"
    prompt = (
        f"You are an automated code patch generator. Fix the issue strictly inside {fn_constraint} in `{file_path}`.\n"
        "Output ONLY a valid unified diff (starting with `--- a/...` and `+++ b/...`).\n"
        "Do NOT modify any code outside the located function. Do NOT include any explanation or prose.\n\n"
        f"Problem statement:\n{redacted_problem}\n\n"
        f"Code snippet:\n{redacted_snippet[:3500]}"
    )

    try:
        if openai_key:
            resp = httpx.post(
                "https://api.openai.com/v1/chat/completions",
                headers={"Authorization": f"Bearer {openai_key}"},
                json={
                    "model": os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.1,
                },
                timeout=20.0,
            )
            if resp.status_code == 200:
                return _extract_unified_diff_only(resp.json()["choices"][0]["message"]["content"])

        if gemini_key:
            model = os.getenv("GEMINI_MODEL", "gemini-2.0-flash")
            resp = httpx.post(
                f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
                params={"key": gemini_key},
                json={
                    "contents": [{"parts": [{"text": prompt}]}],
                    "generationConfig": {"temperature": 0.1},
                },
                timeout=20.0,
            )
            if resp.status_code == 200:
                text = resp.json()["candidates"][0]["content"]["parts"][0]["text"]
                return _extract_unified_diff_only(text)
    except Exception:
        return None
    return None


def generate_patch(
    problem_statement: str,
    code_snippet: str,
    file_path: str = "app.py",
    function_name: Optional[str] = None,
    error_line: Optional[int] = None,
    full_file_content: Optional[str] = None,
) -> Dict[str, Any]:
    """Generate a unified diff strictly limited to the located function, plus patched file content."""
    safe_problem = redact_text(problem_statement or "")
    raw_snippet = _strip_line_numbers(redact_text(code_snippet or ""))
    source = redact_text(full_file_content) if full_file_content else raw_snippet

    source_lines = source.splitlines()
    patched_lines = list(source_lines)
    located_fn = function_name

    if file_path.endswith(".py") and source.strip():
        span = _find_python_function_span(source, function_name=function_name, error_line=error_line)
        if span:
            located_fn, start_ln, end_ln = span
            func_slice = source_lines[start_ln - 1 : end_ln]
            rel_err = (error_line - start_ln) if (error_line is not None and start_ln <= error_line <= end_ln) else None
            new_func_slice = _patch_function_lines_python(func_slice, safe_problem, rel_error_idx=rel_err)
            patched_lines = source_lines[: start_ln - 1] + new_func_slice + source_lines[end_ln:]
        else:
            patched_lines = _patch_function_lines_python(source_lines, safe_problem)
    elif source_lines:
        patched_lines = _patch_function_lines_generic(source_lines, safe_problem)
    else:
        patched_lines = [f"# WAR ROOM fix for {file_path}: {safe_problem[:100]}"]

    # Try LLM unified diff first if configured; otherwise use deterministic function-scoped diff
    llm_diff = _call_llm_for_diff(safe_problem, raw_snippet, file_path, located_fn)
    if llm_diff:
        unified_diff = llm_diff
    else:
        diff_iter = difflib.unified_diff(
            source_lines,
            patched_lines,
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            lineterm="",
            n=3,
        )
        unified_diff = "\n".join(diff_iter)

    new_content = "\n".join(patched_lines) + ("\n" if source.endswith("\n") else "")
    return {
        "file_path": file_path,
        "function_name": located_fn,
        "unified_diff": unified_diff,
        "diff": unified_diff,
        "new_content": new_content,
        "explanation": (
            f"Scoped patch limited to `{located_fn}()` in `{file_path}`."
            if located_fn
            else f"Scoped patch targeting `{file_path}`."
        ),
    }


def generate_unified_diff(
    problem_statement: str,
    code_snippet: str,
    file_path: str = "app.py",
    function_name: Optional[str] = None,
    error_line: Optional[int] = None,
    full_file_content: Optional[str] = None,
) -> str:
    """Output a unified diff string ONLY, limited to the located function."""
    result = generate_patch(
        problem_statement=problem_statement,
        code_snippet=code_snippet,
        file_path=file_path,
        function_name=function_name,
        error_line=error_line,
        full_file_content=full_file_content,
    )
    return result["unified_diff"]
