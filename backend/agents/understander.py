"""
Understander Agent for WAR ROOM.

Input: redacted stack trace + optional related source code (function body & imported modules).
Output (JSON):
  {
    "problem_statement": "<one-paragraph problem statement>",
    "confidence": <float between 0.0 and 1.0>
  }

Always passes all inputs (stack trace AND code context) through redact.py
before any LLM call so sensitive data is never sent to external models.
"""

import ast
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional
import httpx

BACKEND_ROOT = str(Path(__file__).resolve().parent.parent)
if BACKEND_ROOT not in sys.path:
    sys.path.insert(0, BACKEND_ROOT)

from pipeline.redact import redact_text  # noqa: E402


_EXC_LINE_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Fault|Warning|Failure|Interrupt)?)\s*:\s*(.+)$"
)
_PY_FRAME_RE = re.compile(r'File\s+"([^"]+)",\s+line\s+(\d+),\s+in\s+([^\s]+)')
_JS_FRAME_RE = re.compile(r"at\s+([^\s(]+)\s+\(([^:)]+):(\d+)(?::\d+)?\)")


def _clamp_confidence(val: Any, default: float = 0.5) -> float:
    try:
        num = float(val)
    except (TypeError, ValueError):
        num = default
    return round(max(0.0, min(1.0, num)), 3)


def _one_paragraph(text: str) -> str:
    """Collapse any newlines or excessive whitespace into a single clean paragraph."""
    return re.sub(r"\s+", " ", (text or "").strip())


def build_related_code_context(
    repo_files: List[Dict[str, Any]],
    hint_file_path: Optional[str] = None,
    max_chars: int = 5000,
) -> str:
    """Assemble redacted source code of the failing file and related imported modules."""
    if not repo_files:
        return ""

    ordered: List[Dict[str, Any]] = []
    if hint_file_path:
        clean_hint = hint_file_path.lstrip("./")
        for rf in repo_files:
            p = rf.get("path", "")
            if p == clean_hint or p.endswith(f"/{clean_hint}") or p.endswith(clean_hint):
                ordered.append(rf)
        for rf in repo_files:
            if rf not in ordered:
                ordered.append(rf)
    else:
        ordered = list(repo_files)

    chunks: List[str] = []
    used = 0
    for rf in ordered[:4]:
        path = rf.get("path", "unknown")
        content = redact_text(rf.get("content") or rf.get("snippet") or "")
        if not content:
            continue
        piece = f"--- {path} ---\n{content[:1800]}\n"
        if used + len(piece) > max_chars:
            piece = piece[: max(0, max_chars - used)]
        if piece:
            chunks.append(piece)
            used += len(piece)
        if used >= max_chars:
            break
    return "\n".join(chunks)


def _summarize_code_behavior(code_context: str, func_name: Optional[str]) -> Optional[str]:
    """Infer what a function (even with a messy/obfuscated name) actually does from its AST/body."""
    if not code_context:
        return None
    behaviors: List[str] = []
    if "/" in code_context and "//" not in code_context:
        behaviors.append("performs numeric division")
    if re.search(r"\[['\"][^'\"]+['\"]\]", code_context):
        behaviors.append("accesses dictionary keys directly")
    if re.search(r"\b(?:int|float|Decimal)\s*\(", code_context):
        behaviors.append("parses numeric inputs")
    if re.search(r"\b(?:None|Optional)\b|\.\w+\(", code_context):
        behaviors.append("invokes attributes/methods on runtime objects")
    if re.search(r"\b(?:for|while)\b|\[\d+\]|\[-1\]", code_context):
        behaviors.append("iterates or indexes collections")

    if not behaviors:
        return None
    label = f"`{func_name}()`" if func_name else "the failing code"
    return f"Inspecting the implementation of {label} and related code shows it {', '.join(behaviors[:3])}"


def _call_llm_if_configured(redacted_trace: str, redacted_code: str = "") -> Optional[Dict[str, Any]]:
    """Optionally invoke an LLM (OpenAI or Gemini) with both redacted stack trace AND related code."""
    openai_key = os.getenv("OPENAI_API_KEY")
    gemini_key = os.getenv("GEMINI_API_KEY")
    if not openai_key and not gemini_key:
        return None

    code_section = (
        f"\n\nRelated repository code (redacted):\n{redacted_code[:4500]}"
        if redacted_code
        else ""
    )
    prompt = (
        "You are a senior reliability engineer performing root-cause analysis.\n"
        "Even if function or variable names are messy, abbreviated, or obfuscated, infer their real "
        "business intent from the surrounding code and related files.\n"
        "Return ONLY valid JSON with exactly two keys:\n"
        '  "problem_statement": a single concise paragraph explaining the root cause, what the failing code actually does, and why it crashed,\n'
        '  "confidence": a float between 0.0 and 1.0.\n\n'
        f"Redacted stack trace:\n{redacted_trace[:3500]}"
        f"{code_section}"
    )

    try:
        if openai_key:
            resp = httpx.post(
                "https://api.openai.com/v1/chat/completions",
                headers={"Authorization": f"Bearer {openai_key}"},
                json={
                    "model": os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
                    "response_format": {"type": "json_object"},
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.1,
                },
                timeout=15.0,
            )
            if resp.status_code == 200:
                content = resp.json()["choices"][0]["message"]["content"]
                parsed = json.loads(content)
                if "problem_statement" in parsed and "confidence" in parsed:
                    return {
                        "problem_statement": _one_paragraph(str(parsed["problem_statement"])),
                        "confidence": _clamp_confidence(parsed["confidence"]),
                    }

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
                            "generationConfig": {"responseMimeType": "application/json", "temperature": 0.1},
                        },
                        timeout=25.0,
                    )
                    if resp.status_code == 200:
                        content = resp.json()["candidates"][0]["content"]["parts"][0]["text"]
                        parsed = json.loads(content)
                        if "problem_statement" in parsed and "confidence" in parsed:
                            return {
                                "problem_statement": _one_paragraph(str(parsed["problem_statement"])),
                                "confidence": _clamp_confidence(parsed["confidence"]),
                            }
                except Exception:
                    continue
    except Exception:
        return None
    return None


def _heuristic_understand(
    redacted_trace: str,
    error_title: Optional[str] = None,
    app_url: Optional[str] = None,
    status_code: Optional[int] = None,
    redacted_code: str = "",
) -> Dict[str, Any]:
    """Deterministic stack-trace + code-body analyzer producing a one-paragraph problem statement and confidence [0, 1]."""
    lines = [ln.strip() for ln in (redacted_trace or "").splitlines() if ln.strip()]

    exc_type: Optional[str] = None
    exc_msg: Optional[str] = None
    file_path: Optional[str] = None
    line_no: Optional[str] = None
    func_name: Optional[str] = None

    for ln in lines:
        py_m = _PY_FRAME_RE.search(ln)
        if py_m:
            file_path, line_no, func_name = py_m.group(1), py_m.group(2), py_m.group(3)
            continue
        js_m = _JS_FRAME_RE.search(ln)
        if js_m:
            func_name, file_path, line_no = js_m.group(1), js_m.group(2), js_m.group(3)
            continue
        exc_m = _EXC_LINE_RE.match(ln)
        if exc_m:
            exc_type, exc_msg = exc_m.group(1), exc_m.group(2)

    confidence = 0.35
    if lines:
        confidence += 0.15
    if exc_type and exc_msg:
        confidence += 0.25
    elif error_title:
        confidence += 0.15
    if file_path and line_no:
        confidence += 0.18
    elif file_path:
        confidence += 0.1
    if redacted_code:
        confidence += 0.05

    confidence = _clamp_confidence(confidence)

    behavior_note = _summarize_code_behavior(redacted_code, func_name)
    behavior_sentence = f" {behavior_note}." if behavior_note else ""

    target_desc = f"on {app_url}" if app_url else "in the deployed application"
    http_desc = f" returning HTTP {status_code}" if status_code else ""

    if exc_type and file_path:
        loc_desc = f"`{file_path}` line {line_no}" + (f" in `{func_name}`" if func_name else "")
        statement = (
            f"An unhandled `{exc_type}` ({exc_msg}) occurred {target_desc}{http_desc}, "
            f"originating at {loc_desc}.{behavior_sentence} Defensive input validation or safe error "
            f"handling inside this function is required to restore service stability."
        )
    elif exc_type:
        statement = (
            f"An unhandled `{exc_type}` ({exc_msg}) occurred {target_desc}{http_desc}.{behavior_sentence} "
            f"The exception message points to a runtime failure that interrupted request execution."
        )
    elif error_title:
        statement = (
            f"Monitoring detected `{error_title}` {target_desc}{http_desc}.{behavior_sentence} "
            f"Inspect the affected handler and related code to confirm the exact failing line."
        )
    else:
        statement = (
            f"An application failure was detected {target_desc}{http_desc}, but the provided stack trace "
            f"was empty or lacked structured exception frames, limiting automated root-cause certainty."
        )

    return {
        "problem_statement": _one_paragraph(statement),
        "confidence": confidence,
    }


def understand_stack_trace(
    redacted_stack_trace: str,
    error_title: Optional[str] = None,
    app_url: Optional[str] = None,
    status_code: Optional[int] = None,
    code_context: str = "",
) -> Dict[str, Any]:
    """Analyze a redacted stack trace + related code and return {'problem_statement': str, 'confidence': float}."""
    safe_trace = redact_text(redacted_stack_trace or "")
    safe_title = redact_text(error_title) if error_title else None
    safe_code = redact_text(code_context or "")

    llm_result = _call_llm_if_configured(safe_trace, safe_code)
    if llm_result:
        return llm_result

    return _heuristic_understand(
        redacted_trace=safe_trace,
        error_title=safe_title,
        app_url=app_url,
        status_code=status_code,
        redacted_code=safe_code,
    )


def understand_stack_trace_json(
    redacted_stack_trace: str,
    error_title: Optional[str] = None,
    app_url: Optional[str] = None,
    status_code: Optional[int] = None,
    code_context: str = "",
) -> str:
    """Return the understander output serialized as a JSON string."""
    result = understand_stack_trace(
        redacted_stack_trace=redacted_stack_trace,
        error_title=error_title,
        app_url=app_url,
        status_code=status_code,
        code_context=code_context,
    )
    return json.dumps(result)


if __name__ == "__main__":
    raw = sys.stdin.read()
    print(understand_stack_trace_json(raw))
