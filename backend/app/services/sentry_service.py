"""Sentry API integration: API key validation and latest unresolved issue retrieval."""

import os
from pathlib import Path
from typing import Any, Dict, List, Optional
import httpx

SENTRY_API_BASE = "https://sentry.io/api/0"
DEFAULT_SENTRY_ORG = os.getenv("SENTRY_ORG", "balance-6w")
DEFAULT_SENTRY_PROJECT = os.getenv("SENTRY_PROJECT", "clash_ofcommits")


def _load_env_var(name: str) -> Optional[str]:
    """Read an env var from process environment, falling back to backend/.env if present."""
    val = os.getenv(name)
    if val:
        return val.strip()
    env_path = Path(__file__).resolve().parent.parent.parent / ".env"
    if env_path.is_file():
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            if k.strip() == name:
                return v.strip().strip('"').strip("'")
    return None


def get_sentry_auth_token(override_token: Optional[str] = None) -> Optional[str]:
    """Return SENTRY_AUTH_TOKEN from env (or explicit override if provided)."""
    return _load_env_var("SENTRY_AUTH_TOKEN") or (override_token.strip() if override_token else None)


def _headers(api_key: str) -> Dict[str, str]:
    return {
        "Authorization": f"Bearer {api_key.strip()}",
        "Accept": "application/json",
        "User-Agent": "WAR-ROOM-Agent/1.0",
    }


def _extract_location_and_trace(
    exceptions: List[Dict[str, Any]],
    fallback_title: str,
) -> Dict[str, Any]:
    """Build formatted stack trace text plus primary file_path and line_number."""
    trace_lines: List[str] = []
    file_path: Optional[str] = None
    line_number: Optional[int] = None

    for exc in exceptions:
        exc_type = exc.get("type") or "Exception"
        exc_value = exc.get("value") or fallback_title
        trace_lines.append(f"{exc_type}: {exc_value}")
        frames = exc.get("frames") or []
        for frame in frames:
            fname = frame.get("filename") or "unknown"
            func = frame.get("function") or "<anonymous>"
            lineno = frame.get("lineNo")
            trace_lines.append(f"  File \"{fname}\", line {lineno if lineno is not None else '?'}, in {func}")
            context_lines = frame.get("context") or []
            for ctx in context_lines:
                if isinstance(ctx, (list, tuple)) and len(ctx) == 2 and ctx[0] == lineno:
                    trace_lines.append(f"    {str(ctx[1]).strip()}")

        # Prefer the deepest in-app frame; fall back to the last frame
        in_app_frames = [f for f in frames if f.get("inApp") and f.get("filename")]
        chosen = in_app_frames[-1] if in_app_frames else (frames[-1] if frames else None)
        if chosen:
            file_path = chosen.get("filename")
            line_number = chosen.get("lineNo")

    return {
        "stack_trace": "\n".join(trace_lines),
        "file_path": file_path,
        "line_number": line_number,
    }


async def validate_sentry_api_key(api_key: str) -> Dict[str, Any]:
    """Validate a Sentry Auth Token by making authenticated API requests to Sentry."""
    async with httpx.AsyncClient(timeout=15.0) as client:
        hdrs = _headers(api_key)
        org_resp = await client.get(f"{SENTRY_API_BASE}/organizations/", headers=hdrs)
        if org_resp.status_code == 401:
            raise ValueError(
                "Invalid Sentry API key (401 Unauthorized). Please generate an Auth Token with project:read and event:read scopes."
            )
        if org_resp.status_code == 403:
            raise ValueError(
                "Sentry API key lacks required permissions (403 Forbidden). Ensure org:read, project:read, and event:read scopes are enabled."
            )
        if org_resp.status_code != 200:
            raise ValueError(
                f"Sentry API validation failed ({org_resp.status_code}): {org_resp.text[:200]}"
            )

        orgs_raw = org_resp.json()
        organizations = [
            {"slug": o["slug"], "name": o.get("name", o["slug"])}
            for o in orgs_raw
            if isinstance(o, dict) and "slug" in o
        ]

        proj_resp = await client.get(f"{SENTRY_API_BASE}/projects/", headers=hdrs)
        projects: List[Dict[str, Any]] = []
        if proj_resp.status_code == 200:
            for p in proj_resp.json():
                org_info = p.get("organization") or {}
                projects.append(
                    {
                        "slug": p.get("slug"),
                        "name": p.get("name"),
                        "platform": p.get("platform"),
                        "organization_slug": org_info.get("slug"),
                        "organization_name": org_info.get("name"),
                    }
                )

        return {
            "valid": True,
            "organizations": organizations,
            "projects": projects,
        }


async def fetch_latest_unresolved_issue(
    api_key: Optional[str] = None,
    org_slug: Optional[str] = None,
    project_slug: Optional[str] = None,
) -> Dict[str, Any]:
    """Call Sentry API for the latest unresolved issue and return error_title, stack_trace, file_path, line_number."""
    token = get_sentry_auth_token(api_key)
    org = org_slug or DEFAULT_SENTRY_ORG
    proj = project_slug or DEFAULT_SENTRY_PROJECT

    if not token:
        return {
            "fetched": False,
            "reason": "SENTRY_AUTH_TOKEN is not set in environment",
            "organization": org,
            "project": proj,
            "error_title": None,
            "stack_trace": "",
            "file_path": None,
            "line_number": None,
            "issues": [],
            "hint_filenames": [],
        }

    async with httpx.AsyncClient(timeout=20.0) as client:
        hdrs = _headers(token)
        issues_resp = await client.get(
            f"{SENTRY_API_BASE}/projects/{org}/{proj}/issues/",
            headers=hdrs,
            params={"query": "is:unresolved", "sort": "date", "limit": 1},
        )
        if issues_resp.status_code != 200:
            return {
                "fetched": False,
                "reason": f"Sentry API returned HTTP {issues_resp.status_code} for {org}/{proj}: {issues_resp.text[:160]}",
                "organization": org,
                "project": proj,
                "error_title": None,
                "stack_trace": "",
                "file_path": None,
                "line_number": None,
                "issues": [],
                "hint_filenames": [],
            }

        issues_raw = issues_resp.json()
        # If the selected project has no unresolved issues, auto-check other accessible projects in the same org
        if not issues_raw:
            all_proj_resp = await client.get(f"{SENTRY_API_BASE}/projects/", headers=hdrs)
            if all_proj_resp.status_code == 200:
                for p in all_proj_resp.json():
                    p_org = (p.get("organization") or {}).get("slug")
                    p_slug = p.get("slug")
                    if p_org == org and p_slug and p_slug != proj:
                        alt_resp = await client.get(
                            f"{SENTRY_API_BASE}/projects/{p_org}/{p_slug}/issues/",
                            headers=hdrs,
                            params={"query": "is:unresolved", "sort": "date", "limit": 1},
                        )
                        if alt_resp.status_code == 200 and alt_resp.json():
                            issues_raw = alt_resp.json()
                            proj = p_slug
                            break

        if not issues_raw:
            return {
                "fetched": True,
                "reason": f"No unresolved issues found in Sentry project {org}/{proj}",
                "organization": org,
                "project": proj,
                "issue_count": 0,
                "error_title": None,
                "stack_trace": "",
                "file_path": None,
                "line_number": None,
                "issues": [],
                "hint_filenames": [],
            }

        issue = issues_raw[0]
        issue_id = issue.get("id")
        error_title = issue.get("title") or "Unhandled Sentry Error"
        event_id: Optional[str] = None
        exceptions: List[Dict[str, Any]] = []
        breadcrumbs: List[Dict[str, Any]] = []
        tags: Dict[str, Any] = {}
        request_info: Dict[str, Any] = {}
        hint_filenames: List[str] = []

        if issue_id:
            ev_resp = await client.get(
                f"{SENTRY_API_BASE}/issues/{issue_id}/events/latest/",
                headers=hdrs,
            )
            if ev_resp.status_code == 200:
                ev = ev_resp.json()
                event_id = str(ev.get("eventID") or ev.get("id") or "") or None
                for tag in ev.get("tags", []):
                    if isinstance(tag, dict) and tag.get("key"):
                        tags[tag["key"]] = tag.get("value")

                for entry in ev.get("entries", []):
                    entry_type = entry.get("type")
                    entry_data = entry.get("data") or {}

                    if entry_type == "exception":
                        for exc in entry_data.get("values", []):
                            frames = []
                            stacktrace = exc.get("stacktrace") or {}
                            for frame in stacktrace.get("frames", [])[-12:]:
                                fname = frame.get("filename") or frame.get("absPath")
                                if fname and not fname.startswith("<"):
                                    hint_filenames.append(fname)
                                frames.append(
                                    {
                                        "filename": fname,
                                        "function": frame.get("function"),
                                        "lineNo": frame.get("lineNo"),
                                        "context": frame.get("context", []),
                                        "inApp": frame.get("inApp", False),
                                    }
                                )
                            exceptions.append(
                                {
                                    "type": exc.get("type"),
                                    "value": exc.get("value"),
                                    "frames": frames,
                                }
                            )

                    elif entry_type == "breadcrumbs":
                        crumbs = entry_data.get("values", [])[-12:]
                        breadcrumbs = [
                            {
                                "timestamp": c.get("timestamp"),
                                "category": c.get("category"),
                                "level": c.get("level"),
                                "message": c.get("message") or str(c.get("data", "")),
                            }
                            for c in crumbs
                        ]

                    elif entry_type == "request":
                        request_info = {
                            "url": entry_data.get("url"),
                            "method": entry_data.get("method"),
                        }

        loc = _extract_location_and_trace(exceptions, error_title)
        issue_summary = {
            "id": issue_id,
            "short_id": issue.get("shortId"),
            "title": error_title,
            "culprit": issue.get("culprit"),
            "level": issue.get("level", "error"),
            "count": issue.get("count"),
            "user_count": issue.get("userCount"),
            "first_seen": issue.get("firstSeen"),
            "last_seen": issue.get("lastSeen"),
            "permalink": issue.get("permalink"),
            "exceptions": exceptions,
            "breadcrumbs": breadcrumbs,
            "tags": tags,
            "request": request_info,
            "file_path": loc["file_path"],
            "line_number": loc["line_number"],
            "stack_trace": loc["stack_trace"],
        }

        return {
            "fetched": True,
            "organization": org,
            "project": proj,
            "issue_count": 1,
            "error_title": error_title,
            "stack_trace": loc["stack_trace"],
            "file_path": loc["file_path"],
            "line_number": loc["line_number"],
            "issue_id": issue_id,
            "event_id": event_id,
            "last_seen": issue.get("lastSeen"),
            "short_id": issue.get("shortId"),
            "permalink": issue.get("permalink"),
            "issues": [issue_summary],
            "hint_filenames": list(dict.fromkeys(hint_filenames)),
        }


async def fetch_sentry_error_details(
    api_key: Optional[str] = None,
    org_slug: Optional[str] = None,
    project_slug: Optional[str] = None,
) -> Dict[str, Any]:
    """Retrieve the latest unresolved Sentry issue details (using env SENTRY_AUTH_TOKEN and balance-6w/clash_ofcommits by default)."""
    return await fetch_latest_unresolved_issue(
        api_key=api_key,
        org_slug=org_slug or DEFAULT_SENTRY_ORG,
        project_slug=project_slug or DEFAULT_SENTRY_PROJECT,
    )


async def resolve_sentry_issue(
    issue_id: str,
    api_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Mark a Sentry issue as resolved via Sentry REST API."""
    token = get_sentry_auth_token(api_key)
    cleaned_id = str(issue_id or "").split(":", 1)[0].strip()
    if not token or not cleaned_id:
        return {"resolved": False, "issue_id": cleaned_id, "reason": "Missing Sentry token or issue_id"}

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.put(
                f"{SENTRY_API_BASE}/issues/{cleaned_id}/",
                headers=_headers(token),
                json={"status": "resolved"},
            )
        if resp.status_code == 200:
            return {"resolved": True, "issue_id": cleaned_id}
        return {
            "resolved": False,
            "issue_id": cleaned_id,
            "status_code": resp.status_code,
            "reason": f"Sentry returned HTTP {resp.status_code}: {resp.text[:160]}",
        }
    except Exception as exc:
        return {"resolved": False, "issue_id": cleaned_id, "reason": str(exc)}
