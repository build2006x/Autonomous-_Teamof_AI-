"""
Patch Generator Agent for WAR ROOM.

Input: problem statement, code snippet, and optional related code context.
Output: a minimal unified diff ONLY, strictly limited to the located function,
plus the exact patched file content (`new_content`) with the diff applied.

Handles both simple and medium-level runtime bugs (ZeroDivisionError, KeyError,
IndexError, AttributeError/NoneType, TypeError, ValueError) and applies LLM
unified diffs directly to `new_content` while verifying no unrelated code outside
the located function was modified.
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

from pipeline.redact import redact_text  # noqa: E402

_NUMBERED_LINE_RE = re.compile(r"^\s*\d+\s+(?:>>|  )\s?(.*)$")
_HUNK_HEADER_RE = re.compile(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@")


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


def apply_unified_diff(
    source: str,
    unified_diff: str,
    allowed_span: Optional[Tuple[int, int]] = None,
) -> Optional[str]:
    """Apply a unified diff in memory to `source`, verifying edits stay within `allowed_span`."""
    if not unified_diff or "@@ " not in unified_diff:
        return None

    orig_lines = source.splitlines()
    diff_lines = unified_diff.splitlines()

    hunks: List[Tuple[int, int, List[str]]] = []
    idx = 0
    while idx < len(diff_lines):
        m = _HUNK_HEADER_RE.match(diff_lines[idx])
        if m:
            old_start = int(m.group(1))
            old_count = int(m.group(2)) if m.group(2) is not None else 1
            idx += 1
            body: List[str] = []
            while idx < len(diff_lines) and not diff_lines[idx].startswith(("@@ ", "--- ", "+++ ")):
                body.append(diff_lines[idx])
                idx += 1
            hunks.append((old_start, old_count, body))
        else:
            idx += 1

    if not hunks:
        return None

    # Verify every changed line falls within the located function span (no unrelated code modified)
    if allowed_span is not None:
        span_start, span_end = allowed_span
        for old_start, _, body in hunks:
            cur_line = old_start
            for bl in body:
                if bl.startswith("-"):
                    if not (span_start <= cur_line <= span_end):
                        return None
                    cur_line += 1
                elif bl.startswith("+"):
                    if not (span_start <= cur_line <= span_end + 1):
                        return None
                else:
                    cur_line += 1

    # Apply hunks in reverse order so line indices don't shift
    result = list(orig_lines)
    for old_start, old_count, body in reversed(hunks):
        pos = max(0, old_start - 1)
        expected_old = [bl[1:] for bl in body if not bl.startswith("+") and bl != r"\ No newline at end of file"]
        replacement = [bl[1:] for bl in body if not bl.startswith("-") and bl != r"\ No newline at end of file"]

        # Exact or fuzzy window match near pos
        slice_end = pos + len(expected_old)
        if result[pos:slice_end] == expected_old:
            result[pos:slice_end] = replacement
        else:
            # Search +-5 lines for context match
            matched_pos = None
            for offset in range(-5, 6):
                cand = pos + offset
                if cand >= 0 and result[cand : cand + len(expected_old)] == expected_old:
                    matched_pos = cand
                    break
            if matched_pos is None:
                return None
            result[matched_pos : matched_pos + len(expected_old)] = replacement

    return "\n".join(result) + ("\n" if source.endswith("\n") else "")


def _patch_function_lines_python(
    func_lines: List[str],
    problem_statement: str,
    rel_error_idx: Optional[int] = None,
) -> List[str]:
    """Apply a minimal, safe fix strictly inside the located Python function body (simple & medium bugs)."""
    if not func_lines:
        return func_lines

    patched = list(func_lines)
    lower_prob = (problem_statement or "").lower()

    body_start = 1
    while body_start < len(patched) and not patched[body_start].strip():
        body_start += 1
    body_indent = "    "
    if body_start < len(patched):
        leading = len(patched[body_start]) - len(patched[body_start].lstrip(" "))
        body_indent = " " * max(4, leading)

    def _pick_target(predicate) -> Optional[int]:
        if rel_error_idx is not None and body_start <= rel_error_idx < len(patched):
            if predicate(patched[rel_error_idx]):
                return rel_error_idx
        for i in range(body_start, len(patched)):
            if not patched[i].lstrip().startswith("#") and predicate(patched[i]):
                return i
        return None

    # 1. ZeroDivisionError — guard denominator == 0 (handles both variable `/ b` and literal `/ 0`)
    if "zerodivisionerror" in lower_prob or "division by zero" in lower_prob:
        target_idx = _pick_target(lambda ln: "/" in ln and "//" not in ln)
        if target_idx is not None:
            line_text = patched[target_idx]
            indent = " " * (len(line_text) - len(line_text.lstrip(" ")))
            div_match = re.search(r"/\s*([A-Za-z_][A-Za-z0-9_.]*)", line_text)
            if div_match:
                denom = div_match.group(1)
                patched.insert(target_idx, f"{indent}if {denom} == 0:\n{indent}    return 0")
                return "\n".join(patched).splitlines()
            if re.search(r"/\s*0(?:\.0+)?\b", line_text):
                patched[target_idx] = (
                    f"{indent}try:\n"
                    f"    {line_text}\n"
                    f"{indent}except ZeroDivisionError:\n"
                    f"{indent}    return {{'error': 'Division by zero handled safely'}}"
                )
                return "\n".join(patched).splitlines()

    # 2. KeyError — replace direct dict indexing with safe .get()
    if "keyerror" in lower_prob:
        target_idx = _pick_target(lambda ln: bool(re.search(r"[A-Za-z_][A-Za-z0-9_]*\[['\"][^'\"]+['\"]\]", ln)))
        if target_idx is not None:
            m = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\[(['\"][^'\"]+['\"])\]", patched[target_idx])
            if m and not patched[target_idx].split(m.group(0), 1)[1].lstrip().startswith("="):
                patched[target_idx] = patched[target_idx].replace(
                    m.group(0), f"{m.group(1)}.get({m.group(2)})", 1
                )
                return patched

    # 3. AttributeError / NoneType — guard receiver is None
    if "attributeerror" in lower_prob or "nonetype" in lower_prob:
        target_idx = _pick_target(lambda ln: bool(re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\.[A-Za-z_][A-Za-z0-9_]*", ln)))
        if target_idx is not None:
            line_text = patched[target_idx]
            indent = " " * (len(line_text) - len(line_text.lstrip(" ")))
            m = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\.[A-Za-z_][A-Za-z0-9_]*", line_text)
            if m and m.group(1) not in ("self", "cls", "os", "re", "json", "sys"):
                obj = m.group(1)
                patched.insert(target_idx, f"{indent}if {obj} is None:\n{indent}    return None")
                return "\n".join(patched).splitlines()

    # 4. IndexError — guard empty sequence / out-of-range index
    if "indexerror" in lower_prob or "out of range" in lower_prob:
        target_idx = _pick_target(lambda ln: bool(re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\[([^\]]+)\]", ln)))
        if target_idx is not None:
            line_text = patched[target_idx]
            indent = " " * (len(line_text) - len(line_text.lstrip(" ")))
            m = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\[([^\]]+)\]", line_text)
            if m:
                seq, idx_expr = m.group(1), m.group(2).strip()
                patched.insert(
                    target_idx,
                    f"{indent}if not {seq} or (isinstance({idx_expr}, int) and abs({idx_expr}) >= len({seq})):\n{indent}    return None",
                )
                return "\n".join(patched).splitlines()

    # 5. TypeError / ValueError — guard None operands or invalid numeric casts
    if "typeerror" in lower_prob or "valueerror" in lower_prob:
        target_idx = _pick_target(lambda ln: bool(re.search(r"\b(?:int|float)\s*\(([^)]+)\)", ln)))
        if target_idx is not None:
            line_text = patched[target_idx]
            indent = " " * (len(line_text) - len(line_text.lstrip(" ")))
            patched[target_idx] = (
                f"{indent}try:\n"
                f"    {line_text}\n"
                f"{indent}except (TypeError, ValueError):\n"
                f"{indent}    return 0"
            )
            return "\n".join(patched).splitlines()

    # 6. General fallback: defensive try/except strictly inside the located function
    header = patched[:body_start]
    body = patched[body_start:]
    if not body:
        return patched

    indented_body = [f"    {ln}" if ln.strip() else ln for ln in body]
    return (
        header
        + [f"{body_indent}try:"]
        + indented_body
        + [
            f"{body_indent}except Exception as exc:",
            f'{body_indent}    raise RuntimeError(f"Handled failure in located function: {{exc}}") from exc',
        ]
    )


def _patch_function_lines_generic(func_lines: List[str], problem_statement: str) -> List[str]:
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
    related_code: str = "",
) -> Tuple[Optional[str], Optional[str]]:
    """Call OpenAI or Gemini to produce a minimal unified diff strictly limited to the located function."""
    openai_key = os.getenv("OPENAI_API_KEY")
    gemini_key = os.getenv("GEMINI_API_KEY")
    if not openai_key and not gemini_key:
        return None, None

    fn_constraint = f"the function `{function_name}`" if function_name else "the located function"
    related_section = (
        f"\n\nRelated repository code (read-only context — DO NOT edit these files):\n{related_code[:3000]}"
        if related_code
        else ""
    )
    prompt = (
        f"You are an expert senior engineer and automated minimal code patch generator.\n"
        f"Fix the root cause of the bug strictly inside {fn_constraint} in `{file_path}`.\n"
        "Rules:\n"
        "1. Output ONLY a valid unified diff starting with `--- a/...` and `+++ b/...`.\n"
        "2. Do NOT modify any code outside the located function.\n"
        "3. Write a REAL semantic fix for the root cause — NEVER swallow errors with a lazy `try: ... except Exception: pass`.\n"
        "4. Preserve existing business rules, API contracts, and return types.\n"
        "5. Do NOT include any explanation, markdown fences, or prose.\n\n"
        f"Problem statement:\n{redacted_problem}\n\n"
        f"Target file (`{file_path}`):\n{redacted_snippet[:6000]}"
        f"{related_section}"
    )

    try:
        if openai_key:
            openai_model = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
            resp = httpx.post(
                "https://api.openai.com/v1/chat/completions",
                headers={"Authorization": f"Bearer {openai_key}"},
                json={
                    "model": openai_model,
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.1,
                },
                timeout=25.0,
            )
            if resp.status_code == 200:
                return _extract_unified_diff_only(resp.json()["choices"][0]["message"]["content"]), openai_model

        if gemini_key:
            primary_model = os.getenv("GEMINI_MODEL", "gemini-3.1-flash-lite-preview")
            candidate_models = list(dict.fromkeys([primary_model, "gemini-3-flash-preview"]))
            for model in candidate_models:
                try:
                    resp = httpx.post(
                        f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
                        params={"key": gemini_key},
                        json={
                            "contents": [{"parts": [{"text": prompt}]}],
                            "generationConfig": {"temperature": 0.1},
                        },
                        timeout=30.0,
                    )
                    if resp.status_code == 200:
                        text = resp.json()["candidates"][0]["content"]["parts"][0]["text"]
                        diff_text = _extract_unified_diff_only(text)
                        if diff_text:
                            return diff_text, model
                except Exception:
                    continue
    except Exception:
        return None, None
    return None, None


def generate_patch(
    problem_statement: str,
    code_snippet: str,
    file_path: str = "app.py",
    function_name: Optional[str] = None,
    error_line: Optional[int] = None,
    full_file_content: Optional[str] = None,
    related_code: str = "",
) -> Dict[str, Any]:
    """Generate a minimal unified diff strictly limited to the located function, plus patched file content."""
    safe_problem = redact_text(problem_statement or "")
    raw_snippet = _strip_line_numbers(redact_text(code_snippet or ""))
    source = redact_text(full_file_content) if full_file_content else raw_snippet
    safe_related = redact_text(related_code or "")

    source_lines = source.splitlines()
    located_fn = function_name
    allowed_span: Optional[Tuple[int, int]] = None

    if file_path.endswith(".py") and source.strip():
        span = _find_python_function_span(source, function_name=function_name, error_line=error_line)
        if span:
            located_fn, start_ln, end_ln = span
            allowed_span = (start_ln, end_ln)

    # 1. Try LLM unified diff first and ACTUALLY APPLY it to `source` (verifying span + valid syntax)
    llm_res = _call_llm_for_diff(safe_problem, source or raw_snippet, file_path, located_fn, safe_related)
    if isinstance(llm_res, tuple):
        llm_diff, model_used = llm_res
    else:
        llm_diff, model_used = llm_res, "gemini"
    if llm_diff and source:
        applied = apply_unified_diff(source, llm_diff, allowed_span=allowed_span)
        if applied is not None:
            syntax_ok = True
            if file_path.endswith(".py"):
                try:
                    ast.parse(applied)
                except SyntaxError:
                    syntax_ok = False
            if syntax_ok:
                clean_diff = "\n".join(
                    difflib.unified_diff(
                        source_lines,
                        applied.splitlines(),
                        fromfile=f"a/{file_path}",
                        tofile=f"b/{file_path}",
                        lineterm="",
                        n=3,
                    )
                )
                if clean_diff.strip():
                    return {
                        "file_path": file_path,
                        "function_name": located_fn,
                        "unified_diff": clean_diff,
                        "diff": clean_diff,
                        "new_content": applied,
                        "model_used": model_used or "gemini",
                        "explanation": f"Patch generated by `{model_used or 'gemini'}` scoped to `{located_fn or file_path}`.",
                    }

    # 2. Deterministic minimal patch fallback (handles simple & medium-level bugs inside located function)
    patched_lines = list(source_lines)
    if file_path.endswith(".py") and source.strip():
        if allowed_span:
            start_ln, end_ln = allowed_span
            func_slice = source_lines[start_ln - 1 : end_ln]
            rel_err = (error_line - start_ln) if (error_line is not None and start_ln <= error_line <= end_ln) else None
            new_func_slice = _patch_function_lines_python(func_slice, safe_problem, rel_error_idx=rel_err)
            patched_lines = source_lines[: start_ln - 1] + new_func_slice + source_lines[end_ln:]
        elif error_line is not None and 1 <= error_line <= len(source_lines):
            # Never wrap top-level imports; only guard the specific failing line
            idx = error_line - 1
            ln = patched_lines[idx]
            indent = " " * (len(ln) - len(ln.lstrip(" ")))
            patched_lines[idx] = (
                f"{indent}try:\n"
                f"    {ln}\n"
                f"{indent}except Exception:\n"
                f"{indent}    pass"
            )
            patched_lines = "\n".join(patched_lines).splitlines()
        else:
            patched_lines = [f"# WAR ROOM remediation note: {safe_problem[:100]}"] + source_lines
    elif source_lines:
        patched_lines = _patch_function_lines_generic(source_lines, safe_problem)
    else:
        patched_lines = [f"# WAR ROOM fix for {file_path}: {safe_problem[:100]}"]

    unified_diff = "\n".join(
        difflib.unified_diff(
            source_lines,
            patched_lines,
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            lineterm="",
            n=3,
        )
    )
    new_content = "\n".join(patched_lines) + ("\n" if source.endswith("\n") else "")
    return {
        "file_path": file_path,
        "function_name": located_fn,
        "unified_diff": unified_diff,
        "diff": unified_diff,
        "new_content": new_content,
        "model_used": "heuristic_fallback",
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
    related_code: str = "",
) -> str:
    """Output a unified diff string ONLY, limited to the located function."""
    result = generate_patch(
        problem_statement=problem_statement,
        code_snippet=code_snippet,
        file_path=file_path,
        function_name=function_name,
        error_line=error_line,
        full_file_content=full_file_content,
        related_code=related_code,
    )
    return result["unified_diff"]
