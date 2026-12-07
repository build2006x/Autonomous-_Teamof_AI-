"""
LangGraph Incident Orchestrator for WAR ROOM.

State holds:
  - incident
  - problem
  - location
  - patch
  - test_result
  - retry_count
  - confidence

Nodes:
  understand -> locate -> generate -> test -> gate -> (notify | generate [retry] | escalate)

Every node persists its step and updated fields to the SQLite `incidents` table
and pushes a timestamped event to the Live Agent Feed (`agent_events`).
"""

import json
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, TypedDict

from langgraph.graph import END, START, StateGraph

BACKEND_ROOT = str(Path(__file__).resolve().parent.parent)
if BACKEND_ROOT not in sys.path:
    sys.path.insert(0, BACKEND_ROOT)

from pipeline import incident_analyzer, notifier  # noqa: E402
from agents.generator import generate_patch  # noqa: E402
from agents.locator import (  # noqa: E402
    DEFAULT_GITHUB_REPO,
    clone_repo_to_temp,
    get_github_token,
    locate_error_in_repo,
    locate_in_files,
)
from agents.tester import run_agent4_tester  # noqa: E402
from agents.understander import build_related_code_context, understand_stack_trace  # noqa: E402
from pipeline.redact import redact_payload  # noqa: E402
from app.database import (  # noqa: E402
    compute_patch_fingerprint,
    get_db,
    get_verified_patch,
    log_agent_event,
    save_patch,
    save_verified_patch,
    utc_now_iso,
)

MAX_RETRIES = 3
MIN_CONFIDENCE_THRESHOLD = 0.7


class WarRoomState(TypedDict):
    project_id: int
    incident_id: int
    incident: Dict[str, Any]
    problem: Dict[str, Any]
    location: Dict[str, Any]
    patch: Dict[str, Any]
    test_result: Dict[str, Any]
    last_test_error: str
    retry_count: int
    confidence: float
    fingerprint: str
    cache_hit: bool
    decision: str
    steps_log: List[Dict[str, Any]]


def _record_step(
    state: WarRoomState,
    node_name: str,
    level: str,
    message: str,
    updates: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Append step to orchestrator_steps, save to `incidents` table, and push to Live Agent Feed."""
    step_entry = {
        "node": node_name,
        "timestamp": utc_now_iso(),
        "level": level,
        "message": message,
        "retry_count": state.get("retry_count", 0),
        "confidence": round(float(state.get("confidence", 0.0)), 3),
    }
    steps = list(state.get("steps_log") or [])
    steps.append(step_entry)

    # Push to Live Agent Feed (`agent_events`)
    log_agent_event(state["project_id"], node_name, level, message)

    # Persist step + any updated incident columns to `incidents` table
    col_updates: Dict[str, Any] = {
        "orchestrator_steps": json.dumps(steps),
        "confidence": round(float(state.get("confidence", 0.0)), 3),
    }
    if updates:
        col_updates.update(updates)

    set_clause = ", ".join(f"{col} = ?" for col in col_updates.keys())
    values = list(col_updates.values()) + [state["incident_id"]]
    with get_db() as conn:
        conn.execute(f"UPDATE incidents SET {set_clause} WHERE id = ?", values)

    return steps


# ---------------------------------------------------------------------------
# LangGraph Nodes: understand, locate, generate, test, gate, escalate, notify
# ---------------------------------------------------------------------------


def understand_node(state: WarRoomState) -> Dict[str, Any]:
    """Node 1: Redact incident payload, run agents/understander.py, and save problem & confidence to state."""
    sanitized_incident = redact_payload(state["incident"])
    app_url = sanitized_incident.get("app_url") or ""
    health_check = sanitized_incident.get("health_check") or {}
    sentry_data = sanitized_incident.get("sentry_data") or {}
    repo_files = sanitized_incident.get("repo_files") or []

    severity = incident_analyzer._classify_severity(health_check.get("status_code"), sentry_data)
    primary_exc = incident_analyzer._extract_primary_exception(sentry_data)
    diagnosis = incident_analyzer._build_root_cause(app_url, health_check, primary_exc, repo_files)

    # Assemble redacted stack trace for agents/understander.py
    redacted_stack_trace = sentry_data.get("stack_trace") or ""
    if not redacted_stack_trace and primary_exc:
        lines = [f"{primary_exc.get('type', 'Exception')}: {primary_exc.get('value', '')}"]
        for f in primary_exc.get("frames") or []:
            lines.append(
                f'  File "{f.get("filename", "unknown")}", line {f.get("lineNo", 0)}, in {f.get("function", "<module>")}'
            )
        redacted_stack_trace = "\n".join(lines)
    if not redacted_stack_trace:
        redacted_stack_trace = health_check.get("error_message") or ""

    related_code = build_related_code_context(
        repo_files=repo_files,
        hint_file_path=sentry_data.get("file_path"),
    )
    understood = understand_stack_trace(
        redacted_stack_trace=redacted_stack_trace,
        error_title=sentry_data.get("error_title") or diagnosis["title"],
        app_url=app_url,
        status_code=health_check.get("status_code"),
        code_context=related_code,
    )
    problem_statement = understood["problem_statement"]
    confidence = float(understood["confidence"])

    problem = {
        "severity": severity,
        "title": diagnosis["title"],
        "problem_statement": problem_statement,
        "summary": problem_statement,
        "root_cause": diagnosis["root_cause"],
        "primary_exception": primary_exc,
    }

    next_state = {**state, "incident": sanitized_incident, "problem": problem, "confidence": confidence}
    steps = _record_step(
        next_state,
        "understand",
        "info",
        f"Understander agent: {diagnosis['title']} (confidence={confidence:.2f})",
        updates={
            "severity": severity,
            "title": diagnosis["title"],
            "summary": problem_statement,
            "root_cause": diagnosis["root_cause"],
            "sentry_error_details": json.dumps(sentry_data),
        },
    )
    return {
        "incident": sanitized_incident,
        "problem": problem,
        "confidence": confidence,
        "steps_log": steps,
    }


def locate_node(state: WarRoomState) -> Dict[str, Any]:
    """Node 2: Use agents/locator.py to locate file, function, line range, and 20 lines of context."""
    inc = state["incident"]
    sentry_data = inc.get("sentry_data") or {}
    repo_files = inc.get("repo_files") or []
    problem = state.get("problem") or {}
    problem_statement = problem.get("problem_statement") or problem.get("summary") or ""
    primary_exc = problem.get("primary_exception")

    hint_file_path = sentry_data.get("file_path")
    hint_line_number = sentry_data.get("line_number")
    if (not hint_file_path or hint_line_number is None) and primary_exc and primary_exc.get("frames"):
        top = primary_exc["frames"][-1]
        hint_file_path = hint_file_path or top.get("filename")
        hint_line_number = hint_line_number if hint_line_number is not None else top.get("lineNo")

    located: Dict[str, Any]
    effective_gh_token = inc.get("github_token") or get_github_token()
    if repo_files:
        located = locate_in_files(
            problem_statement=problem_statement,
            files=repo_files,
            hint_file_path=hint_file_path,
            hint_line_number=hint_line_number,
        )
    elif effective_gh_token:
        try:
            located = locate_error_in_repo(
                problem_statement=problem_statement,
                repo=inc.get("repo_full_name") or DEFAULT_GITHUB_REPO,
                hint_file_path=hint_file_path,
                hint_line_number=hint_line_number,
                github_token=effective_gh_token,
            )
        except Exception:
            located = locate_in_files(
                problem_statement=problem_statement,
                files=[],
                hint_file_path=hint_file_path,
                hint_line_number=hint_line_number,
            )
    else:
        located = locate_in_files(
            problem_statement=problem_statement,
            files=[],
            hint_file_path=hint_file_path,
            hint_line_number=hint_line_number,
        )

    file_path = located.get("file_path")
    line_number = located.get("error_line") or hint_line_number
    matched_file: Optional[Dict[str, Any]] = None
    if file_path and located.get("file_content"):
        matched_file = {"path": file_path, "content": located["file_content"]}

    affected_files = [rf["path"] for rf in repo_files if rf.get("path")]
    if file_path and file_path not in affected_files:
        affected_files.insert(0, file_path)

    confidence = float(state.get("confidence", 0.5))
    if matched_file:
        confidence = min(0.95, round(confidence + 0.1, 3))

    location = {
        "file_path": file_path,
        "function": located.get("function"),
        "line_number": line_number,
        "line_start": located.get("line_start"),
        "line_end": located.get("line_end"),
        "context": located.get("context", ""),
        "affected_files": affected_files,
        "matched_file": matched_file,
    }

    range_str = (
        f"L{located['line_start']}-L{located['line_end']}"
        if located.get("line_start") and located.get("line_end")
        else (f":{line_number}" if line_number else "")
    )
    fn_str = f" in {located['function']}()" if located.get("function") else ""
    loc_label = f"{file_path or 'repository root'} {range_str}{fn_str}".strip()

    code_context_payload = (
        [{"path": file_path, "snippet": located.get("context") or located.get("file_content", "")[:1500]}]
        if file_path
        else [{"path": rf["path"], "snippet": rf.get("content", "")[:1500]} for rf in repo_files]
    )

    # Compute (exception_type, file, line) fingerprint and check `verified_patches` before generator
    exc_type = (
        (primary_exc or {}).get("type")
        or (problem.get("title") or "UnknownError").split(":", 1)[0].strip()
    )
    fingerprint = compute_patch_fingerprint(exc_type, file_path or "", line_number) if file_path else ""
    cached = get_verified_patch(fingerprint) if fingerprint else None

    if cached:
        cached_patch: Dict[str, Any] = {
            "file_path": cached["file_path"],
            "function_name": cached.get("function_name") or located.get("function"),
            "unified_diff": cached["unified_diff"],
            "diff": cached["unified_diff"],
            "new_content": cached.get("patched_content") or "",
            "explanation": f"Reused verified patch from cache (fingerprint={fingerprint[:12]}, hits={cached['hit_count']}).",
            "from_verified_cache": True,
            "fingerprint": fingerprint,
        }
        patch_id = save_patch(
            incident_id=state["incident_id"],
            project_id=state["project_id"],
            attempt=1,
            file_path=cached_patch["file_path"],
            function_name=cached_patch.get("function_name") or "",
            unified_diff=cached_patch["unified_diff"],
            patched_content=cached_patch["new_content"],
        )
        cached_patch["patch_id"] = patch_id
        cached_patch["attempt"] = 1

        next_state = {
            **state,
            "location": location,
            "patch": cached_patch,
            "fingerprint": fingerprint,
            "cache_hit": True,
            "confidence": confidence,
        }
        steps = _record_step(
            next_state,
            "locate",
            "ok",
            f"Locator found {loc_label} — verified_patches HIT ({fingerprint[:12]}), skipping generator -> sandbox test",
            updates={
                "affected_files": json.dumps(affected_files),
                "code_context": json.dumps(code_context_payload),
                "proposed_patch": json.dumps(cached_patch),
            },
        )
        return {
            "location": location,
            "patch": cached_patch,
            "fingerprint": fingerprint,
            "cache_hit": True,
            "confidence": confidence,
            "steps_log": steps,
        }

    next_state = {
        **state,
        "location": location,
        "fingerprint": fingerprint,
        "cache_hit": False,
        "confidence": confidence,
    }
    steps = _record_step(
        next_state,
        "locate",
        "ok" if file_path else "warn",
        f"Locator agent found {loc_label} ({len(affected_files)} file(s) in scope)",
        updates={
            "affected_files": json.dumps(affected_files),
            "code_context": json.dumps(code_context_payload),
        },
    )
    return {
        "location": location,
        "fingerprint": fingerprint,
        "cache_hit": False,
        "confidence": confidence,
        "steps_log": steps,
    }


def generate_node(state: WarRoomState) -> Dict[str, Any]:
    """Node 3: Run agents/generator.py to produce a function-scoped unified diff and save to `patches` table."""
    problem = state.get("problem") or {}
    location = state.get("location") or {}
    retry_count = int(state.get("retry_count", 0))
    last_test_error = (state.get("last_test_error") or "").strip()
    matched_file = location.get("matched_file") or {}

    file_path = location.get("file_path") or matched_file.get("path") or "WAR_ROOM_INCIDENT_FIX.md"
    function_name = location.get("function")
    code_snippet = location.get("context") or matched_file.get("content", "")
    problem_statement = problem.get("problem_statement") or problem.get("summary") or problem.get("title", "")
    if retry_count > 0 and last_test_error:
        problem_statement = f"{problem_statement}\nPrevious test failure (retry {retry_count}): {last_test_error}"

    related_code = build_related_code_context(
        repo_files=state["incident"].get("repo_files") or [],
        hint_file_path=file_path,
    )
    patch = generate_patch(
        problem_statement=problem_statement,
        code_snippet=code_snippet,
        file_path=file_path,
        function_name=function_name,
        error_line=location.get("line_number"),
        full_file_content=matched_file.get("content") or None,
        related_code=related_code,
    )
    attempt = retry_count + 1
    patch_id = save_patch(
        incident_id=state["incident_id"],
        project_id=state["project_id"],
        attempt=attempt,
        file_path=patch["file_path"],
        function_name=patch.get("function_name") or "",
        unified_diff=patch["unified_diff"],
        patched_content=patch.get("new_content", ""),
    )
    patch["patch_id"] = patch_id
    patch["attempt"] = attempt
    if last_test_error:
        patch["previous_test_error"] = last_test_error

    fn_label = f"::{patch['function_name']}()" if patch.get("function_name") else ""
    retry_note = f" with feedback: {last_test_error[:100]}" if (retry_count > 0 and last_test_error) else ""
    next_state = {**state, "patch": patch}
    steps = _record_step(
        next_state,
        "generate",
        "info",
        f"Generator saved patch #{patch_id} (attempt {attempt}) for {patch['file_path']}{fn_label}{retry_note}",
        updates={"proposed_patch": json.dumps(patch)},
    )
    return {"patch": patch, "steps_log": steps}


def test_node(state: WarRoomState) -> Dict[str, Any]:
    """Node 4 (Agent 4): Run isolated Docker/temp sandbox (`git apply` + `pytest`) and return pass/fail + failing tests."""
    patch = state.get("patch") or {}
    inc = state.get("incident") or {}
    repo_path = inc.get("repo_path")
    temp_clone: Optional[Path] = None

    try:
        if not repo_path and inc.get("repo_full_name") and get_github_token(inc.get("github_token")):
            try:
                temp_clone = clone_repo_to_temp(
                    repo=inc["repo_full_name"],
                    github_token=inc.get("github_token"),
                )
                repo_path = str(temp_clone)
            except Exception:
                repo_path = None

        problem_stmt = (state.get("problem") or {}).get("problem_statement") or ""
        test_result = run_agent4_tester(
            patch=patch,
            repo_path=Path(repo_path) if repo_path else None,
            problem_statement=problem_stmt,
        )
    finally:
        if temp_clone and temp_clone.exists():
            shutil.rmtree(temp_clone, ignore_errors=True)

    confidence = float(state.get("confidence", 0.5))
    if test_result.get("passed"):
        confidence = min(0.98, round(confidence + 0.15, 3))
    else:
        confidence = max(0.1, round(confidence - 0.25, 3))

    failing = test_result.get("failing_tests") or []
    fail_suffix = f" | failing={', '.join(failing[:5])}" if failing else ""
    next_state = {**state, "test_result": test_result, "confidence": confidence}
    steps = _record_step(
        next_state,
        "test",
        "ok" if test_result.get("passed") else "error",
        f"Agent 4 ({test_result.get('execution_mode', 'sandbox')}): {test_result.get('status', 'fail').upper()} — "
        f"{test_result.get('tests_passed', 0)}/{test_result.get('tests_run', 0)} passed{fail_suffix} "
        f"(confidence={confidence:.2f})",
        updates={"sandbox_result": json.dumps(test_result)},
    )
    return {"test_result": test_result, "confidence": confidence, "steps_log": steps}


def _format_test_error(test_result: Dict[str, Any], confidence: float) -> str:
    """Summarize test failure or low confidence to feed back into the generator node."""
    parts: List[str] = []
    failing = test_result.get("failing_tests") or []
    if failing:
        parts.append(f"failing_tests={', '.join(failing)}")
    reg = test_result.get("regression_check")
    if reg and not test_result.get("passed"):
        parts.append(str(reg))
    logs = test_result.get("logs") or []
    if logs and not test_result.get("passed"):
        parts.append(f"log={logs[-1]}")
    if confidence < MIN_CONFIDENCE_THRESHOLD:
        parts.append(f"confidence={confidence:.2f} < {MIN_CONFIDENCE_THRESHOLD:.2f}")
    return "; ".join(parts) or "Sandbox verification failed"


def gate_node(state: WarRoomState) -> Dict[str, Any]:
    """Node 5: Quality gate — require passed tests & confidence >= 0.7; up to 3 retries with test error, else escalate."""
    test_result = state.get("test_result") or {}
    patch = state.get("patch") or {}
    unified_diff_check = (patch.get("unified_diff") or patch.get("diff") or "").strip()
    is_placeholder_patch = (
        "+# WAR ROOM fix for " in unified_diff_check
        or "+# WAR ROOM remediation note:" in unified_diff_check
    )
    passed = bool(test_result.get("passed")) and not is_placeholder_patch
    confidence = float(state.get("confidence", 0.0))
    retry_count = int(state.get("retry_count", 0))
    last_test_error = ""

    if passed and confidence >= MIN_CONFIDENCE_THRESHOLD:
        decision = "notify"
        level = "ok"
        # Persist passing diff into `verified_patches` keyed by (exception_type, file, line) fingerprint
        location = state.get("location") or {}
        problem = state.get("problem") or {}
        patch = state.get("patch") or {}
        file_path = location.get("file_path") or patch.get("file_path")
        unified_diff = patch.get("unified_diff") or patch.get("diff") or ""
        if file_path and unified_diff:
            primary_exc = problem.get("primary_exception") or {}
            exc_type = primary_exc.get("type") or (problem.get("title") or "UnknownError").split(":", 1)[0].strip()
            fp = save_verified_patch(
                exception_type=exc_type,
                file_path=file_path,
                line_number=location.get("line_number"),
                function_name=location.get("function") or patch.get("function_name") or "",
                unified_diff=unified_diff,
                patched_content=patch.get("new_content") or "",
            )
            msg = (
                f"Gate PASSED (confidence={confidence:.2f} >= {MIN_CONFIDENCE_THRESHOLD:.2f}, "
                f"retries={retry_count}/{MAX_RETRIES}) — saved verified_patch {fp[:12]} -> routing to notify"
            )
        else:
            msg = (
                f"Gate PASSED (confidence={confidence:.2f} >= {MIN_CONFIDENCE_THRESHOLD:.2f}, "
                f"retries={retry_count}/{MAX_RETRIES}) -> routing to notify"
            )
    elif retry_count < MAX_RETRIES:
        decision = "generate"
        retry_count += 1
        last_test_error = _format_test_error(test_result, confidence)
        level = "warn"
        msg = (
            f"Gate RETRY ({retry_count}/{MAX_RETRIES}) — {last_test_error} "
            f"-> looping back to generator with test error"
        )
    else:
        decision = "escalate"
        last_test_error = _format_test_error(test_result, confidence)
        level = "error"
        msg = (
            f"Gate LIMIT HIT ({retry_count}/{MAX_RETRIES} retries, confidence={confidence:.2f}) "
            f"— {last_test_error} -> escalating and stopping"
        )

    next_state = {
        **state,
        "decision": decision,
        "retry_count": retry_count,
        "last_test_error": last_test_error,
    }
    steps = _record_step(next_state, "gate", level, msg)
    return {
        "decision": decision,
        "retry_count": retry_count,
        "last_test_error": last_test_error,
        "steps_log": steps,
    }


def escalate_node(state: WarRoomState) -> Dict[str, Any]:
    """Node 6: Escalate incident when automated fix fails sandbox or confidence is too low."""
    inc = state["incident"]
    problem = state.get("problem") or {}
    location = state.get("location") or {}
    patch = state.get("patch") or {}
    test_result = state.get("test_result") or {}

    report_md = incident_analyzer._format_markdown_report(
        app_url=inc.get("app_url") or "",
        severity=problem.get("severity", "HIGH"),
        title=f"[ESCALATED] {problem.get('title', 'Incident')}",
        summary=problem.get("summary", ""),
        root_cause=problem.get("root_cause", ""),
        health_check=inc.get("health_check") or {},
        primary_exc=problem.get("primary_exception"),
        affected_files=location.get("affected_files") or [],
        proposed_patch=patch,
        sandbox_result=test_result,
    )

    steps = _record_step(
        state,
        "escalate",
        "error",
        f"Escalated INC-{state['incident_id']} to on-call engineer (manual intervention required)",
        updates={
            "status": "escalated",
            "report_markdown": report_md,
        },
    )
    notifier.notify_incident(
        project_id=state["project_id"],
        incident_id=state["incident_id"],
        event_type="escalation",
        title=problem.get("title", "Incident Escalated"),
        summary=problem.get("problem_statement") or problem.get("summary") or "",
        pr_url=None,
        severity=problem.get("severity", "HIGH"),
    )
    return {"steps_log": steps}


def notify_node(state: WarRoomState) -> Dict[str, Any]:
    """Node 7: Finalize report and notify developer for PR approval."""
    inc = state["incident"]
    problem = state.get("problem") or {}
    location = state.get("location") or {}
    patch = state.get("patch") or {}
    test_result = state.get("test_result") or {}

    report_md = incident_analyzer._format_markdown_report(
        app_url=inc.get("app_url") or "",
        severity=problem.get("severity", "HIGH"),
        title=problem.get("title", "Incident"),
        summary=problem.get("summary", ""),
        root_cause=problem.get("root_cause", ""),
        health_check=inc.get("health_check") or {},
        primary_exc=problem.get("primary_exception"),
        affected_files=location.get("affected_files") or [],
        proposed_patch=patch,
        sandbox_result=test_result,
    )

    steps = _record_step(
        state,
        "notify",
        "ok",
        f"INC-{state['incident_id']} ready for developer approval (confidence={state.get('confidence', 0.0):.2f})",
        updates={
            "status": "pending_approval",
            "report_markdown": report_md,
        },
    )
    notifier.notify_incident(
        project_id=state["project_id"],
        incident_id=state["incident_id"],
        event_type="pass",
        title=problem.get("title", "Incident Fix Verified"),
        summary=problem.get("problem_statement") or problem.get("summary") or "",
        pr_url=None,
        severity=problem.get("severity", "HIGH"),
    )
    return {"steps_log": steps}


def _route_after_locate(state: WarRoomState) -> str:
    return "test" if state.get("cache_hit") else "generate"


def _route_after_gate(state: WarRoomState) -> str:
    return state.get("decision") or "escalate"


def build_war_room_graph():
    """Build and compile the 7-node LangGraph StateGraph for WAR ROOM."""
    builder = StateGraph(WarRoomState)

    builder.add_node("understand", understand_node)
    builder.add_node("locate", locate_node)
    builder.add_node("generate", generate_node)
    builder.add_node("test", test_node)
    builder.add_node("gate", gate_node)
    builder.add_node("escalate", escalate_node)
    builder.add_node("notify", notify_node)

    builder.add_edge(START, "understand")
    builder.add_edge("understand", "locate")
    builder.add_conditional_edges(
        "locate",
        _route_after_locate,
        {
            "test": "test",
            "generate": "generate",
        },
    )
    builder.add_edge("generate", "test")
    builder.add_edge("test", "gate")
    builder.add_conditional_edges(
        "gate",
        _route_after_gate,
        {
            "generate": "generate",
            "notify": "notify",
            "escalate": "escalate",
        },
    )
    builder.add_edge("notify", END)
    builder.add_edge("escalate", END)

    return builder.compile()


def run_incident_orchestrator(
    project_id: int,
    app_url: str,
    health_check: Dict[str, Any],
    sentry_data: Dict[str, Any],
    repo_files: List[Dict[str, Any]],
    repo_full_name: Optional[str] = None,
    github_token: Optional[str] = None,
) -> int:
    """Create an incident record and execute the full LangGraph orchestration workflow."""
    triggered_at = utc_now_iso()
    with get_db() as conn:
        cur = conn.execute(
            """
            INSERT INTO incidents (
                project_id, triggered_at, status, severity, title, summary,
                root_cause, affected_files, sentry_error_details, code_context,
                proposed_patch, sandbox_result, report_markdown, orchestrator_steps, confidence
            )
            VALUES (?, ?, 'analyzing', 'HIGH', 'Analyzing incident...', 'Running LangGraph orchestrator...',
                    '', '[]', '{}', '[]', '{}', '{}', '', '[]', 0.0)
            """,
            (project_id, triggered_at),
        )
        incident_id = int(cur.lastrowid)

    initial_state: WarRoomState = {
        "project_id": project_id,
        "incident_id": incident_id,
        "incident": {
            "app_url": app_url,
            "health_check": health_check,
            "sentry_data": sentry_data,
            "repo_files": repo_files,
            "repo_full_name": repo_full_name,
            "github_token": github_token,
        },
        "problem": {},
        "location": {},
        "patch": {},
        "test_result": {},
        "last_test_error": "",
        "retry_count": 0,
        "confidence": 0.0,
        "fingerprint": "",
        "cache_hit": False,
        "decision": "",
        "steps_log": [],
    }

    graph = build_war_room_graph()
    graph.invoke(initial_state)
    return incident_id
