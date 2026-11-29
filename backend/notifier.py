"""
Notifier Module for WAR ROOM.

Sends a plain-English incident summary and Pull Request link via SendGrid
and pushes a live update to the dashboard feed (`agent_events`).

Triggered on:
  - `pass`        (sandbox tests & quality gate passed; ready for approval)
  - `escalation`  (retries exhausted or confidence below threshold)
  - `pr_opened`   (developer approved fix and GitHub PR was opened)
"""

import os
import sys
from pathlib import Path
from typing import Any, Dict, Optional
import httpx

BACKEND_ROOT = str(Path(__file__).resolve().parent)
if BACKEND_ROOT not in sys.path:
    sys.path.insert(0, BACKEND_ROOT)

from redact import redact_text  # noqa: E402
from app.database import get_db, log_agent_event  # noqa: E402

SENDGRID_API_URL = "https://api.sendgrid.com/v3/mail/send"


def _load_env_var(name: str) -> Optional[str]:
    val = os.getenv(name)
    if val:
        return val.strip()
    env_path = Path(__file__).resolve().parent / ".env"
    if env_path.is_file():
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            if k.strip() == name:
                return v.strip().strip('"').strip("'")
    return None


def _resolve_recipient_email(project_id: int, override_email: Optional[str] = None) -> Optional[str]:
    if override_email:
        return override_email.strip()
    env_to = _load_env_var("NOTIFY_TO_EMAIL") or _load_env_var("SENDGRID_TO_EMAIL")
    if env_to:
        return env_to
    try:
        with get_db() as conn:
            row = conn.execute(
                """
                SELECT u.email
                FROM projects p
                JOIN users u ON u.id = p.user_id
                WHERE p.id = ?
                """,
                (project_id,),
            ).fetchone()
        if row and row["email"]:
            return str(row["email"])
    except Exception:
        pass
    return None


def _build_email_content(
    incident_id: int,
    event_type: str,
    title: str,
    summary: str,
    pr_url: Optional[str],
    severity: str,
) -> Dict[str, str]:
    safe_title = redact_text(title or f"Incident #{incident_id}")
    safe_summary = redact_text(summary or "No summary available.")

    event_labels = {
        "pass": ("Fix Verified & Ready for Approval", "ok"),
        "escalation": ("Incident Escalated — Manual Attention Required", "error"),
        "pr_opened": ("Pull Request Opened for Review", "ok"),
        "deployed": ("Fix Deployed Successfully", "ok"),
    }
    label, _ = event_labels.get(event_type, ("Incident Update", "info"))
    subject = f"[WAR ROOM][{severity}] INC-{incident_id}: {label}"

    pr_line = f"Pull Request: {pr_url}" if pr_url else "Pull Request: Not opened yet"
    plain_body = (
        f"WAR ROOM Notification — {label}\n"
        f"{'=' * 56}\n\n"
        f"Incident: INC-{incident_id} ({severity})\n"
        f"Title: {safe_title}\n\n"
        f"Summary:\n{safe_summary}\n\n"
        f"{pr_line}\n"
    )
    return {"subject": subject, "plain_body": plain_body}


def send_sendgrid_email(
    to_email: str,
    subject: str,
    plain_body: str,
    api_key: Optional[str] = None,
    from_email: Optional[str] = None,
) -> Dict[str, Any]:
    """Send an email via the SendGrid v3 Mail Send API."""
    key = api_key or _load_env_var("SENDGRID_API_KEY")
    sender = from_email or _load_env_var("SENDGRID_FROM_EMAIL") or "warroom@notifications.local"

    if not key:
        return {"sent": False, "reason": "SENDGRID_API_KEY not configured"}
    if not to_email:
        return {"sent": False, "reason": "No recipient email configured"}

    payload = {
        "personalizations": [{"to": [{"email": to_email}], "subject": subject}],
        "from": {"email": sender, "name": "WAR ROOM"},
        "content": [{"type": "text/plain", "value": plain_body}],
    }
    try:
        resp = httpx.post(
            SENDGRID_API_URL,
            headers={
                "Authorization": f"Bearer {key}",
                "Content-Type": "application/json",
            },
            json=payload,
            timeout=15.0,
        )
        if resp.status_code in (200, 201, 202):
            return {"sent": True, "status_code": resp.status_code, "to": to_email}
        return {
            "sent": False,
            "status_code": resp.status_code,
            "reason": f"SendGrid returned HTTP {resp.status_code}: {resp.text[:160]}",
        }
    except Exception as exc:
        return {"sent": False, "reason": f"SendGrid request failed: {exc}"}


def notify_incident(
    project_id: int,
    incident_id: int,
    event_type: str,
    title: str,
    summary: str,
    pr_url: Optional[str] = None,
    to_email: Optional[str] = None,
    severity: str = "HIGH",
) -> Dict[str, Any]:
    """Send SendGrid notification (when configured) and push a live update to the dashboard feed."""
    recipient = _resolve_recipient_email(project_id, to_email)
    email_data = _build_email_content(
        incident_id=incident_id,
        event_type=event_type,
        title=title,
        summary=summary,
        pr_url=pr_url,
        severity=severity,
    )

    email_result = send_sendgrid_email(
        to_email=recipient or "",
        subject=email_data["subject"],
        plain_body=email_data["plain_body"],
    )

    feed_level = "error" if event_type == "escalation" else "ok"
    pr_suffix = f" | PR: {pr_url}" if pr_url else ""
    email_suffix = (
        f" | SendGrid email sent to {recipient}"
        if email_result.get("sent")
        else f" | email skipped ({email_result.get('reason')})"
    )
    feed_msg = f"[{event_type.upper()}] INC-{incident_id}: {redact_text(title)}{pr_suffix}{email_suffix}"
    log_agent_event(project_id, "notifier", feed_level, feed_msg)

    return {
        "event_type": event_type,
        "incident_id": incident_id,
        "pr_url": pr_url,
        "email": email_result,
        "feed_message": feed_msg,
    }
