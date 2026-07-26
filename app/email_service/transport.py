"""Email transport — Gmail SMTP primary, Resend fallback."""

import base64
import httpx
import logging
import smtplib
import ssl
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

from ..config import settings

_log = logging.getLogger("orieon.email")


class Attachment:
    """filename + raw bytes + mime type, e.g. an invoice PDF."""
    def __init__(self, filename: str, content: bytes, mime_type: str = "application/pdf"):
        self.filename = filename
        self.content = content
        self.mime_type = mime_type


def _send_gmail_smtp(to: str, subject: str, html: str, attachments: list[Attachment] | None) -> bool:
    """Send via Gmail SMTP using app password. Runs in a thread (blocking)."""
    if not settings.GMAIL_USER or not settings.GMAIL_APP_PASSWORD:
        return False
    try:
        msg = MIMEMultipart("mixed")
        msg["Subject"] = subject
        msg["From"] = settings.FROM_EMAIL
        msg["To"] = to

        body = MIMEMultipart("alternative")
        body.attach(MIMEText(html, "html", "utf-8"))
        msg.attach(body)

        for att in (attachments or []):
            maintype, _, subtype = att.mime_type.partition("/")
            part = MIMEApplication(att.content, _subtype=subtype or "octet-stream")
            part.add_header("Content-Disposition", "attachment", filename=att.filename)
            msg.attach(part)

        ctx = ssl.create_default_context()
        with smtplib.SMTP("smtp.gmail.com", 587) as server:
            server.ehlo()
            server.starttls(context=ctx)
            server.login(settings.GMAIL_USER, settings.GMAIL_APP_PASSWORD)
            server.sendmail(settings.GMAIL_USER, to, msg.as_string())
        _log.info(f"[email] sent via Gmail SMTP → {to} | {subject}" + (f" | attachments={len(attachments)}" if attachments else ""))
        return True
    except Exception as e:
        _log.warning(f"Gmail SMTP failed → {e}")
        return False


async def _send_resend(to: str, subject: str, html: str, attachments: list[Attachment] | None) -> bool:
    """Fallback: send via Resend API."""
    if not settings.RESEND_API_KEY:
        return False
    try:
        payload = {"from": settings.FROM_EMAIL, "to": [to], "subject": subject, "html": html}
        if attachments:
            payload["attachments"] = [
                {"filename": att.filename, "content": base64.b64encode(att.content).decode("ascii")}
                for att in attachments
            ]
        async with httpx.AsyncClient() as client:
            resp = await client.post(
                "https://api.resend.com/emails",
                headers={"Authorization": f"Bearer {settings.RESEND_API_KEY}", "Content-Type": "application/json"},
                json=payload,
                timeout=10.0,
            )
            ok = resp.status_code == 200
        if ok:
            _log.info(f"[email] sent via Resend fallback → {to} | {subject}")
        return ok
    except Exception as e:
        _log.warning(f"Resend fallback failed → {e}")
        return False


async def send_email(to: str, subject: str, html: str, attachments: list[Attachment] | None = None) -> bool:
    if not settings.ENABLE_EMAIL_SENDING:
        _log.info(f"[dry-run] Email suppressed → {to} | {subject}")
        return True

    # Try Gmail SMTP first (500/day free via relay)
    import asyncio
    loop = asyncio.get_event_loop()
    ok = await loop.run_in_executor(None, _send_gmail_smtp, to, subject, html, attachments)
    if ok:
        return True

    # Fallback to Resend (100/day)
    _log.warning(f"Gmail SMTP failed, falling back to Resend for → {to}")
    return await _send_resend(to, subject, html, attachments)
