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
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, TypedDict

from langgraph.graph import END, START, StateGraph

BACKEND_ROOT = str(Path(__file__).resolve().parent)
if BACKEND_ROOT not in sys.path:
    sys.path.insert(0, BACKEND_ROOT)

import incident_analyzer  # noqa: E402
from agents.generator import generate_patch  # noqa: E402
from agents.locator import DEFAULT_GITHUB_REPO, get_github_token, locate_error_in_repo, locate_in_files  # noqa: E402
from agents.understander import understand_stack_trace  # noqa: E402
from redact import redact_payload  # noqa: E402
from app.database import get_db, log_agent_event, save_patch, utc_now_iso  # noqa: E402

MAX_RETRIES = 2
MIN_CONFIDENCE_THRESHOLD = 0.6


class WarRoomState(TypedDict):
    project_id: int
    incident_id: int
    incident: Dict[str, Any]
    problem: Dict[str, Any]
    location: Dict[str, Any]
    patch: Dict[str, Any]
    test_result: Dict[str, Any]
    retry_count: int
    confidence: float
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

    understood = understand_stack_trace(
        redacted_stack_trace=redacted_stack_trace,
        error_title=sentry_data.get("error_title") or diagnosis["title"],
        app_url=app_url,
        status_code=health_check.get("status_code"),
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
    if repo_files:
        located = locate_in_files(
            problem_statement=problem_statement,
            files=repo_files,
            hint_file_path=hint_file_path,
            hint_line_number=hint_line_number,
        )
    elif get_github_token():
        try:
            located = locate_error_in_repo(
                problem_statement=problem_statement,
                repo=inc.get("repo_full_name") or DEFAULT_GITHUB_REPO,
                hint_file_path=hint_file_path,
                hint_line_number=hint_line_number,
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

    next_state = {**state, "location": location, "confidence": confidence}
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
    return {"location": location, "confidence": confidence, "steps_log": steps}


def generate_node(state: WarRoomState) -> Dict[str, Any]:
    """Node 3: Run agents/generator.py to produce a function-scoped unified diff and save to `patches` table."""
    problem = state.get("problem") or {}
    location = state.get("location") or {}
    retry_count = int(state.get("retry_count", 0))
    matched_file = location.get("matched_file") or {}

    file_path = location.get("file_path") or matched_file.get("path") or "WAR_ROOM_INCIDENT_FIX.md"
    function_name = location.get("function")
    code_snippet = location.get("context") or matched_file.get("content", "")
    problem_statement = problem.get("problem_statement") or problem.get("summary") or problem.get("title", "")

    patch = generate_patch(
        problem_statement=problem_statement,
        code_snippet=code_snippet,
        file_path=file_path,
        function_name=function_name,
        error_line=location.get("line_number"),
        full_file_content=matched_file.get("content") or None,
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

    fn_label = f"::{patch['function_name']}()" if patch.get("function_name") else ""
    next_state = {**state, "patch": patch}
    steps = _record_step(
        next_state,
        "generate",
        "info",
        f"Generator saved patch #{patch_id} (attempt {attempt}) for {patch['file_path']}{fn_label}",
        updates={"proposed_patch": json.dumps(patch)},
    )
    return {"patch": patch, "steps_log": steps}


def test_node(state: WarRoomState) -> Dict[str, Any]:
    """Node 4: Run isolated sandbox verification and regression checks on the patch."""
    patch = state.get("patch") or {}
    test_result = incident_analyzer._run_sandbox_verification(patch)

    confidence = float(state.get("confidence", 0.5))
    if test_result.get("passed"):
        confidence = min(0.98, round(confidence + 0.15, 3))
    else:
        confidence = max(0.1, round(confidence - 0.25, 3))

    next_state = {**state, "test_result": test_result, "confidence": confidence}
    steps = _record_step(
        next_state,
        "test",
        "ok" if test_result.get("passed") else "error",
        f"Sandbox test: {test_result.get('tests_passed', 0)}/{test_result.get('tests_run', 0)} passed — "
        f"{test_result.get('regression_check', 'done')} (confidence={confidence:.2f})",
        updates={"sandbox_result": json.dumps(test_result)},
    )
    return {"test_result": test_result, "confidence": confidence, "steps_log": steps}


def gate_node(state: WarRoomState) -> Dict[str, Any]:
    """Node 5: Quality gate — decide whether to notify developer, retry patch, or escalate."""
    test_result = state.get("test_result") or {}
    passed = bool(test_result.get("passed"))
    confidence = float(state.get("confidence", 0.0))
    retry_count = int(state.get("retry_count", 0))

    if passed and confidence >= MIN_CONFIDENCE_THRESHOLD:
        decision = "notify"
        level = "ok"
        msg = f"Gate PASSED (confidence={confidence:.2f}, retries={retry_count}) -> routing to notify"
    elif retry_count < MAX_RETRIES:
        decision = "generate"
        retry_count += 1
        level = "warn"
        msg = f"Gate RETRY ({retry_count}/{MAX_RETRIES}) — test_passed={passed}, confidence={confidence:.2f} -> regenerating patch"
    else:
        decision = "escalate"
        level = "error"
        msg = f"Gate FAILED after {retry_count} retries (confidence={confidence:.2f}) -> routing to escalate"

    next_state = {**state, "decision": decision, "retry_count": retry_count}
    steps = _record_step(next_state, "gate", level, msg)
    return {"decision": decision, "retry_count": retry_count, "steps_log": steps}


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
    return {"steps_log": steps}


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
    builder.add_edge("locate", "generate")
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
        },
        "problem": {},
        "location": {},
        "patch": {},
        "test_result": {},
        "retry_count": 0,
        "confidence": 0.0,
        "decision": "",
        "steps_log": [],
    }

    graph = build_war_room_graph()
    graph.invoke(initial_state)
    return incident_id
