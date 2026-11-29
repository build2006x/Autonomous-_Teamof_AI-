"""
Understander Agent for WAR ROOM.

Input: redacted stack trace string.
Output (JSON):
  {
    "problem_statement": "<one-paragraph problem statement>",
    "confidence": <float between 0.0 and 1.0>
  }

Always passes input through redact.py before any optional LLM call.
"""

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, Optional
import httpx

BACKEND_ROOT = str(Path(__file__).resolve().parent.parent)
if BACKEND_ROOT not in sys.path:
    sys.path.insert(0, BACKEND_ROOT)

from redact import redact_text  # noqa: E402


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


def _call_llm_if_configured(redacted_trace: str) -> Optional[Dict[str, Any]]:
    """Optionally invoke an LLM (OpenAI or Gemini) if API key is set in env."""
    openai_key = os.getenv("OPENAI_API_KEY")
    gemini_key = os.getenv("GEMINI_API_KEY")
    prompt = (
        "You are a senior reliability engineer analyzing a redacted stack trace.\n"
        "Return ONLY valid JSON with exactly two keys:\n"
        '  "problem_statement": a single concise paragraph explaining what failed and why,\n'
        '  "confidence": a float between 0.0 and 1.0.\n\n'
        f"Redacted stack trace:\n{redacted_trace[:4000]}"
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
            model = os.getenv("GEMINI_MODEL", "gemini-2.0-flash")
            resp = httpx.post(
                f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
                params={"key": gemini_key},
                json={
                    "contents": [{"parts": [{"text": prompt}]}],
                    "generationConfig": {"responseMimeType": "application/json", "temperature": 0.1},
                },
                timeout=15.0,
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
        return None
    return None


def _heuristic_understand(
    redacted_trace: str,
    error_title: Optional[str] = None,
    app_url: Optional[str] = None,
    status_code: Optional[int] = None,
) -> Dict[str, Any]:
    """Deterministic stack-trace parser producing a one-paragraph problem statement and confidence [0, 1]."""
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

    # Confidence scoring in [0.0, 1.0] based on telemetry completeness
    confidence = 0.35
    if lines:
        confidence += 0.15
    if exc_type and exc_msg:
        confidence += 0.25
    elif error_title:
        confidence += 0.15
    if file_path and line_no:
        confidence += 0.2
    elif file_path:
        confidence += 0.1

    confidence = _clamp_confidence(confidence)

    # Compose a crisp one-paragraph problem statement
    target_desc = f"on {app_url}" if app_url else "in the deployed application"
    http_desc = f" returning HTTP {status_code}" if status_code else ""

    if exc_type and file_path:
        loc_desc = f"`{file_path}` line {line_no}" + (f" in `{func_name}`" if func_name else "")
        statement = (
            f"An unhandled `{exc_type}` ({exc_msg}) occurred {target_desc}{http_desc}, "
            f"originating at {loc_desc}. The stack trace indicates a runtime failure in this code path "
            f"that requires input validation or defensive error handling to restore service stability."
        )
    elif exc_type:
        statement = (
            f"An unhandled `{exc_type}` ({exc_msg}) occurred {target_desc}{http_desc}. "
            f"Although no exact source line frame was present in the stack trace, the exception message "
            f"points to a runtime failure that interrupted request execution."
        )
    elif error_title:
        statement = (
            f"Monitoring detected `{error_title}` {target_desc}{http_desc}. "
            f"Full stack trace frames were not available, so further inspection of the service logs "
            f"and recent deployments is recommended to confirm the exact failing line."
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
) -> Dict[str, Any]:
    """Analyze a redacted stack trace and return {'problem_statement': str, 'confidence': float}."""
    # Always enforce redaction defensively before any LLM or parser call
    safe_trace = redact_text(redacted_stack_trace or "")
    safe_title = redact_text(error_title) if error_title else None

    llm_result = _call_llm_if_configured(safe_trace)
    if llm_result:
        return llm_result

    return _heuristic_understand(
        redacted_trace=safe_trace,
        error_title=safe_title,
        app_url=app_url,
        status_code=status_code,
    )


def understand_stack_trace_json(
    redacted_stack_trace: str,
    error_title: Optional[str] = None,
    app_url: Optional[str] = None,
    status_code: Optional[int] = None,
) -> str:
    """Return the understander output serialized as a JSON string."""
    result = understand_stack_trace(
        redacted_stack_trace=redacted_stack_trace,
        error_title=error_title,
        app_url=app_url,
        status_code=status_code,
    )
    return json.dumps(result)


if __name__ == "__main__":
    raw = sys.stdin.read()
    print(understand_stack_trace_json(raw))
