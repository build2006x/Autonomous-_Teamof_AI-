"""
Notifier Module for WAR ROOM.

Sends a plain-English incident summary and Pull Request link via SendGrid
and pushes a live update to the dashboard feed (`agent_events`).

Triggered on:
  - `pass`        (sandbox tests & quality gate passed; ready for approval)
  - `escalation`  (retries exhausted or confidence below threshold)
  - `pr_opened`   (developer approved fix and GitHub PR was opened)
"""

from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import os
import smtplib
import sys
from pathlib import Path
from typing import Any, Dict, Optional
import httpx

BACKEND_ROOT = str(Path(__file__).resolve().parent.parent)
if BACKEND_ROOT not in sys.path:
    sys.path.insert(0, BACKEND_ROOT)

from pipeline.redact import redact_text  # noqa: E402
from app.auth import create_approval_token  # noqa: E402
from app.database import get_db, log_agent_event  # noqa: E402

SENDGRID_API_URL = "https://api.sendgrid.com/v3/mail/send"
GMAIL_SMTP_HOST = "smtp.gmail.com"
GMAIL_SMTP_PORT = 465


def _load_env_var(name: str) -> Optional[str]:
    val = os.getenv(name)
    if val:
        return val.strip()
    backend_dir = Path(__file__).resolve().parent.parent
    for env_path in (backend_dir / ".env", backend_dir.parent / ".env"):
        if not env_path.is_file():
            continue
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


def _resolve_project_owner(project_id: int) -> Optional[Dict[str, Any]]:
    try:
        with get_db() as conn:
            row = conn.execute(
                """
                SELECT u.id, u.email
                FROM projects p
                JOIN users u ON u.id = p.user_id
                WHERE p.id = ?
                """,
                (project_id,),
            ).fetchone()
        if row:
            return {"id": int(row["id"]), "email": str(row["email"])}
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
    approve_url: Optional[str] = None,
    reject_url: Optional[str] = None,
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
    approval_plain = ""
    approval_html = ""
    if approve_url and reject_url:
        approval_plain = (
            f"\nDeveloper Approval (one-click):\n"
            f"  Approve & Push to Recovery Branch / PR: {approve_url}\n"
            f"  Reject (push nothing): {reject_url}\n"
        )
        approval_html = (
            f'<div style="margin-top:16px;">'
            f'<a href="{approve_url}" style="display:inline-block;padding:10px 16px;background:#238636;color:#ffffff;text-decoration:none;border-radius:4px;font-weight:600;margin-right:10px;">Approve &amp; Push Fix</a>'
            f'<a href="{reject_url}" style="display:inline-block;padding:10px 16px;background:#da3633;color:#ffffff;text-decoration:none;border-radius:4px;font-weight:600;">Reject</a>'
            f"</div>"
        )

    plain_body = (
        f"WAR ROOM Notification — {label}\n"
        f"{'=' * 56}\n\n"
        f"Incident: INC-{incident_id} ({severity})\n"
        f"Title: {safe_title}\n\n"
        f"Summary:\n{safe_summary}\n\n"
        f"{pr_line}\n"
        f"{approval_plain}"
    )
    html_body = (
        f'<div style="font-family:monospace,sans-serif;background:#0d1117;color:#e6edf3;padding:20px;border:1px solid #30363d;">'
        f'<h2 style="margin:0 0 8px;">WAR ROOM — {label}</h2>'
        f'<p style="color:#8b949e;margin:0 0 12px;">INC-{incident_id} · {severity}</p>'
        f'<p style="font-weight:600;">{safe_title}</p>'
        f'<p style="line-height:1.5;">{safe_summary}</p>'
        f'<p>{pr_line}</p>'
        f"{approval_html}"
        f"</div>"
    )
    return {"subject": subject, "plain_body": plain_body, "html_body": html_body}


def send_gmail_email(
    to_email: str,
    subject: str,
    plain_body: str,
    html_body: Optional[str] = None,
    gmail_user: Optional[str] = None,
    gmail_app_password: Optional[str] = None,
) -> Dict[str, Any]:
    """Send an email via free Google Gmail SMTP using a Gmail App Password."""
    sender = gmail_user or _load_env_var("GMAIL_USER")
    app_pass = (gmail_app_password or _load_env_var("GMAIL_APP_PASSWORD") or "").replace(" ", "")

    if not sender or not app_pass:
        return {"sent": False, "provider": "gmail", "reason": "GMAIL_USER or GMAIL_APP_PASSWORD not configured"}
    if not to_email:
        return {"sent": False, "provider": "gmail", "reason": "No recipient email configured"}

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = f"WAR ROOM <{sender}>"
    msg["To"] = to_email
    msg.attach(MIMEText(plain_body, "plain", "utf-8"))
    if html_body:
        msg.attach(MIMEText(html_body, "html", "utf-8"))

    try:
        with smtplib.SMTP_SSL(GMAIL_SMTP_HOST, GMAIL_SMTP_PORT, timeout=15) as server:
            server.login(sender, app_pass)
            server.sendmail(sender, [to_email], msg.as_string())
        return {"sent": True, "provider": "gmail", "to": to_email}
    except Exception as exc:
        return {"sent": False, "provider": "gmail", "reason": f"Gmail SMTP error: {exc}"}


def send_sendgrid_email(
    to_email: str,
    subject: str,
    plain_body: str,
    html_body: Optional[str] = None,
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

    content_blocks = [{"type": "text/plain", "value": plain_body}]
    if html_body:
        content_blocks.append({"type": "text/html", "value": html_body})

    payload = {
        "personalizations": [{"to": [{"email": to_email}], "subject": subject}],
        "from": {"email": sender, "name": "WAR ROOM"},
        "content": content_blocks,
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
    owner = _resolve_project_owner(project_id)

    approve_url: Optional[str] = None
    reject_url: Optional[str] = None
    if event_type == "pass" and owner:
        public_base = (_load_env_var("WAR_ROOM_PUBLIC_URL") or "http://localhost:8000").rstrip("/")
        approve_tok = create_approval_token(incident_id=incident_id, user_id=owner["id"], action="approve")
        reject_tok = create_approval_token(incident_id=incident_id, user_id=owner["id"], action="reject")
        approve_url = f"{public_base}/api/incidents/{incident_id}/email-decision?token={approve_tok}"
        reject_url = f"{public_base}/api/incidents/{incident_id}/email-decision?token={reject_tok}"

    email_data = _build_email_content(
        incident_id=incident_id,
        event_type=event_type,
        title=title,
        summary=summary,
        pr_url=pr_url,
        severity=severity,
        approve_url=approve_url,
        reject_url=reject_url,
    )

    # Primary: free Google Gmail SMTP (GMAIL_USER + GMAIL_APP_PASSWORD); fallback: SendGrid if configured
    if _load_env_var("GMAIL_USER") and _load_env_var("GMAIL_APP_PASSWORD"):
        email_result = send_gmail_email(
            to_email=recipient or "",
            subject=email_data["subject"],
            plain_body=email_data["plain_body"],
            html_body=email_data.get("html_body"),
        )
    elif _load_env_var("SENDGRID_API_KEY"):
        email_result = send_sendgrid_email(
            to_email=recipient or "",
            subject=email_data["subject"],
            plain_body=email_data["plain_body"],
            html_body=email_data.get("html_body"),
        )
    else:
        email_result = {"sent": False, "reason": "GMAIL_USER / GMAIL_APP_PASSWORD not configured"}

    feed_level = "error" if event_type == "escalation" else "ok"
    pr_suffix = f" | PR: {pr_url}" if pr_url else ""
    provider = email_result.get("provider", "email")
    email_suffix = (
        f" | {provider} email sent to {recipient}"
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
