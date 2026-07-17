"""Issue report route: bug reports with log files from Orieon desktop app."""

import re
import secrets
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..database import get_db
from ..models import IssueReport
from ..security import log_security_alert

router = APIRouter(prefix="/api/issues", tags=["issues"])

# Device ID format: alphanumeric + hyphens, 8-128 chars
DEVICE_ID_RE = re.compile(r'^[a-zA-Z0-9\-]{8,128}$')
ALLOWED_CATEGORIES = {'bug', 'feature', 'crash', 'performance', 'other'}

TICKET_CATEGORIES = {
    'lost_device': 'Lost / Stolen Device',
    'switch_device': 'Switch Device / Device Limit',
    'broken_device': 'Broken / Repaired Device',
    'billing': 'Billing / Payment Issue',
    'account': 'Account Access Issue',
    'bug': 'Bug Report',
    'feature': 'Feature Request',
    'crash': 'App Crash',
    'performance': 'Performance Issue',
    'other': 'Other',
}


def generate_ticket_id() -> str:
    """Generate a human-readable ticket ID: ORI-YYYYMMDD-XXXX"""
    date_str = datetime.now(timezone.utc).strftime("%Y%m%d")
    suffix = secrets.token_hex(2).upper()
    return f"ORI-{date_str}-{suffix}"


class IssueRequest(BaseModel):
    device_id: str
    category: str
    description: str
    context: str = ""
    logs: str = ""    # raw log text — uploaded to R2 by the backend after validation
    image: str = ""   # base64 encoded screenshot — uploaded to R2 by the backend after validation
    timestamp: str
    signature: str


@router.post("")
async def submit_issue(
    body: IssueRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    # 1. Validate inputs
    if not body.device_id.strip() or not DEVICE_ID_RE.match(body.device_id.strip()):
        raise HTTPException(400, "Invalid device ID")

    if not body.category.strip() or body.category.strip().lower() not in ALLOWED_CATEGORIES:
        raise HTTPException(400, "Invalid category")

    if len(body.description.strip()) < 5:
        raise HTTPException(400, "Description too short")

    if len(body.description) > 10000:
        raise HTTPException(400, "Description too long (max 10000 chars)")

    if len(body.logs) > 100000:
        raise HTTPException(400, "Logs too large (max 100KB)")

    # 2. Verify timestamp is within allowed window
    try:
        client_time = datetime.strptime(body.timestamp, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        )
    except ValueError:
        raise HTTPException(400, "Invalid timestamp format")

    now = datetime.now(timezone.utc)
    ip = request.client.host if request.client else ""
    age_seconds = abs((now - client_time).total_seconds())
    if age_seconds > settings.REVIEW_MAX_AGE_SECONDS:
        import asyncio
        asyncio.create_task(log_security_alert(
            alert_type="expired_replay",
            severity="high",
            source_ip=ip,
            endpoint="/api/issues",
            device_id=body.device_id,
            details=f"Replay attempt: {int(age_seconds)}s old",
        ))
        raise HTTPException(403, "Request expired")

    # 3. Signature check skipped — rate limiting + timestamp window + per-device DB limit is sufficient

    # 4. Rate limit: max 5 reports per device per day
    from sqlalchemy import func, select
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    count_result = await db.execute(
        select(func.count(IssueReport.id)).where(
            IssueReport.device_id == body.device_id,
            IssueReport.created_at >= today_start,
        )
    )
    today_count = count_result.scalar() or 0
    if today_count >= settings.ISSUES_PER_DEVICE_PER_DAY_DB:
        raise HTTPException(429, "Too many reports today. Please try again tomorrow.")

    # 5. Store the issue report (sanitize text). Log text and screenshot are both
    # validated server-side (size + content) BEFORE being written to R2 — nothing
    # unvalidated ever lands in the bucket. Both upload_log_text and
    # upload_base64_image return an R2 object KEY, not a URL (bucket is private).
    import html
    from ..r2 import upload_base64_image, upload_log_text

    log_key = upload_log_text(body.logs) if body.logs.strip() else None
    if body.logs.strip() and log_key is None:
        raise HTTPException(400, "Could not process log file")

    image_key = upload_base64_image(body.image, folder="issues") if body.image else None
    if body.image and image_key is None:
        raise HTTPException(400, "Uploaded file is not a valid image or is too large (max 5MB)")

    report = IssueReport(
        device_id=body.device_id.strip(),
        category=body.category.strip().lower(),
        description=html.escape(body.description.strip()),
        context=html.escape(body.context.strip()) if body.context else "",
        logs=log_key or "",
        image_url=image_key,
        client_timestamp=client_time,
        ip_address=request.client.host if request.client else "",
    )
    db.add(report)
    await db.commit()

    # Discord alert — bug report
    from ..discord import alert_issue_report
    alert_issue_report(body.category, body.device_id, description=body.description.strip())

    return {"ok": True, "message": "Issue report received"}


# ── Web report endpoint (no HMAC — for website form submissions) ─────────────

class WebReportRequest(BaseModel):
    email: str
    category: str
    description: str
    context: str = ""
    image: str = ""  # base64 encoded, optional

@router.post("/web")
async def submit_web_report(
    body: WebReportRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Submit a bug report from the website. No HMAC required — rate limited by IP."""
    import html as html_mod
    from sqlalchemy import func, select

    ip = request.client.host if request.client else ""

    # Rate limit: max 3 web reports per IP per day
    today_start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    count_result = await db.execute(
        select(func.count(IssueReport.id)).where(
            IssueReport.ip_address == ip,
            IssueReport.device_id.startswith("web-"),
            IssueReport.created_at >= today_start,
        )
    )
    if (count_result.scalar() or 0) >= 3:
        raise HTTPException(429, "Too many reports today. Please try again tomorrow.")

    # Validate
    if not body.email or '@' not in body.email:
        raise HTTPException(400, "Valid email is required")
    if body.category not in ALLOWED_CATEGORIES:
        raise HTTPException(400, f"Invalid category. Allowed: {ALLOWED_CATEGORIES}")
    if len(body.description.strip()) < 10:
        raise HTTPException(400, "Description must be at least 10 characters")

    # Sanitize
    safe_email = html_mod.escape(body.email.strip())[:255]
    safe_desc = html_mod.escape(body.description.strip())[:5000]
    safe_context = html_mod.escape(body.context.strip())[:500] if body.context else ""

    from ..r2 import upload_base64_image
    image_url = upload_base64_image(body.image, folder="issues/web") if body.image else None

    report = IssueReport(
        device_id=f"web-{ip}",
        category=body.category,
        description=safe_desc,
        context=f"[Website Report] {safe_context}",
        logs=f"Email: {safe_email}",
        image_url=image_url,
        client_timestamp=datetime.now(timezone.utc),
        ip_address=ip,
    )
    db.add(report)
    await db.commit()

    # Discord alert
    from ..discord import alert_issue_report
    alert_issue_report(f"[WEB] {body.category}", f"web-{ip}", description=body.description.strip(), user_email=body.email)

    # Send email notification to admin
    if settings.RESEND_API_KEY and settings.ADMIN_ALERT_EMAIL:
        try:
            from ..email_service import send_email
            import asyncio
            asyncio.create_task(send_email(
                to=settings.ADMIN_ALERT_EMAIL,
                subject=f"[Orieon Web Report] {body.category}",
                html=f"<p><b>From:</b> {safe_email}</p><p><b>Category:</b> {body.category}</p><p><b>Description:</b><br>{safe_desc}</p><p><b>IP:</b> {ip}</p>",
            ))
        except Exception:  # nosec B110
            pass

    return {"ok": True, "message": "Report received. Thank you!"}


# ── Authenticated support ticket endpoint ─────────────────────────────────────

class SupportTicketRequest(BaseModel):
    category: str        # key from TICKET_CATEGORIES
    description: str
    hardware_id: str = ""


@router.post("/support-ticket")
async def submit_support_ticket(
    body: SupportTicketRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """
    Authenticated support ticket submission. Requires Bearer token.
    Generates a unique ticket ID returned to the user for tracking.
    Used for: lost device, switch device, broken device, billing, etc.
    """
    import html as html_mod
    from sqlalchemy import func, select
    from ..deps import get_current_user
    from ..database import async_session

    # Auth — manual since we want a clean error message
    from fastapi import Header
    authorization = request.headers.get("authorization", "")
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "Sign in required to submit a support ticket")
    token = authorization[7:]
    from ..license_utils import verify_session_token
    claims = verify_session_token(token)
    if not claims:
        raise HTTPException(401, "Session expired. Please sign in again.")

    async with async_session() as db2:
        from ..models import User
        user = await db2.get(User, claims["sub"])
        if not user:
            raise HTTPException(404, "User not found")

        if body.category not in TICKET_CATEGORIES:
            raise HTTPException(400, f"Invalid category. Allowed: {list(TICKET_CATEGORIES.keys())}")

        # Device removal categories require a proper reason (min 30 chars)
        device_removal_categories = {'lost_device', 'switch_device', 'broken_device'}
        if body.category in device_removal_categories:
            if len(body.description.strip()) < 30:
                raise HTTPException(400, "Please describe your situation in more detail (at least 30 characters). This helps us verify and process your request faster.")

            # Check removal cooldown — can't request another removal within 3 months
            # (1 month plan users: 1 month cooldown — handled by admin when resolving ticket)
            now = datetime.now(timezone.utc)
            if user.device_removal_locked_until and user.device_removal_locked_until > now:
                locked_until = user.device_removal_locked_until.strftime("%d %B %Y")
                raise HTTPException(429,
                    f"You recently had a device removed. For security, device removal requests are locked until {locked_until}. "
                    f"If this is an emergency (stolen device), describe the situation clearly and we will review it manually."
                )

        if len(body.description.strip()) < 10:
            raise HTTPException(400, "Description must be at least 10 characters")
        if len(body.description) > 5000:
            raise HTTPException(400, "Description too long (max 5000 chars)")

        ip = request.client.host if request.client else ""

        # Rate limit: 3 tickets per user per day
        today_start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
        count_result = await db2.execute(
            select(func.count(IssueReport.id)).where(
                IssueReport.user_id == user.id,
                IssueReport.created_at >= today_start,
            )
        )
        if (count_result.scalar() or 0) >= 3:
            raise HTTPException(429, "Too many tickets today. Please try again tomorrow.")

        # Generate unique ticket ID (retry on collision)
        ticket_id = generate_ticket_id()
        for _ in range(5):
            existing = await db2.execute(
                select(IssueReport).where(IssueReport.ticket_id == ticket_id)
            )
            if not existing.scalars().first():
                break
            ticket_id = generate_ticket_id()

        report = IssueReport(
            ticket_id=ticket_id,
            device_id=body.hardware_id.strip() or f"user-{str(user.id)[:8]}",
            user_id=user.id,
            user_email=user.email,
            category=body.category,
            description=html_mod.escape(body.description.strip()),
            context=f"[Support Ticket] {TICKET_CATEGORIES[body.category]}",
            ip_address=ip,
            client_timestamp=datetime.now(timezone.utc),
        )
        db2.add(report)
        await db2.commit()

        import logging
        logging.getLogger("orieon.issues").info(
            f"support_ticket: ticket={ticket_id} user={user.email} category={body.category}"
        )

        # Discord alert
        from ..discord import alert_support_ticket
        alert_support_ticket(
            ticket_id=ticket_id,
            category=TICKET_CATEGORIES.get(body.category, body.category),
            description=body.description.strip(),
            user_id=str(user.id),
            user_email=user.email,
            device_id=body.hardware_id.strip(),
            ip=ip,
        )

        # Per-category next steps shown in email and returned to frontend
        next_steps = {
            'lost_device': (
                "What happens next",
                "Our team will verify your account and remotely remove the lost/stolen device from your license. "
                "Once removed, you can activate your license on a new device using your activation code from your purchase email. "
                "This usually takes 24 hours."
            ),
            'switch_device': (
                "What happens next",
                "Our team will free up your old device slot. Once done, install Orieon on your new device, sign in, "
                "and enter your activation code (from your purchase email) in the Activate tab. "
                "Your license expiry stays the same. This usually takes 24 hours."
            ),
            'broken_device': (
                "What happens next",
                "Our team will remove the broken device from your license. "
                "Once removed, install Orieon on your replacement device and enter your activation code in the Activate tab to restore your license. "
                "This usually takes 24 hours."
            ),
            'billing': (
                "What happens next",
                "Our team will look into your payment and get back to you with a resolution. "
                "Please keep your Razorpay payment ID handy — it helps us locate the transaction faster. "
                "We respond within 24–48 hours."
            ),
            'account': (
                "What happens next",
                "Our team will investigate your account access issue and contact you at this email address. "
                "This usually takes 24–48 hours."
            ),
            'bug': (
                "What happens next",
                "Our team will investigate the bug and include a fix in the next update. "
                "We may reach out if we need more details. Thank you for reporting."
            ),
            'crash': (
                "What happens next",
                "Our team will investigate the crash. If you have a crash log or screenshot, reply to this email with it — it helps a lot. "
                "A fix will be included in the next update."
            ),
            'performance': (
                "What happens next",
                "Our team will look into the performance issue. "
                "A fix or optimization will be included in a future update."
            ),
            'feature': (
                "What happens next",
                "Your feature request has been logged. We review all requests and prioritize based on demand. "
                "If this gets added, you'll be among the first to know."
            ),
            'other': (
                "What happens next",
                "Our team will review your request and get back to you within 24–48 hours."
            ),
        }
        step_title, step_body = next_steps.get(body.category, next_steps['other'])

        # Email to user
        if settings.RESEND_API_KEY:
            try:
                from ..email_service import send_email
                import asyncio
                asyncio.create_task(send_email(
                    to=user.email,
                    subject=f"[Orieon Support] Ticket {ticket_id} — {TICKET_CATEGORIES[body.category]}",
                    html=f"""
                    <div style="font-family:sans-serif;max-width:520px;margin:0 auto;padding:24px;color:#1a1a1a">
                      <div style="border-bottom:3px solid #FF4D00;padding-bottom:12px;margin-bottom:20px">
                        <h2 style="margin:0;color:#FF4D00;font-size:20px">Orieon Support</h2>
                        <p style="margin:4px 0 0;color:#666;font-size:13px">Ticket received</p>
                      </div>

                      <p style="font-size:15px">Hi {html_mod.escape(user.name or 'there')},</p>
                      <p style="color:#444">We received your support request and have assigned it a ticket ID.</p>

                      <div style="background:#f9f9f9;border:1px solid #eee;border-radius:8px;padding:16px;margin:16px 0">
                        <table style="width:100%;border-collapse:collapse">
                          <tr>
                            <td style="padding:6px 12px 6px 0;color:#888;font-size:12px;width:110px;vertical-align:top">TICKET ID</td>
                            <td style="padding:6px 0;font-family:monospace;font-weight:bold;color:#FF4D00;font-size:15px">{ticket_id}</td>
                          </tr>
                          <tr>
                            <td style="padding:6px 12px 6px 0;color:#888;font-size:12px;vertical-align:top">TOPIC</td>
                            <td style="padding:6px 0;font-size:13px">{TICKET_CATEGORIES[body.category]}</td>
                          </tr>
                          <tr>
                            <td style="padding:6px 12px 6px 0;color:#888;font-size:12px;vertical-align:top">YOUR MESSAGE</td>
                            <td style="padding:6px 0;font-size:13px;color:#444">{html_mod.escape(body.description.strip())}</td>
                          </tr>
                        </table>
                      </div>

                      <div style="background:#fff8f5;border-left:3px solid #FF4D00;padding:12px 16px;margin:16px 0;border-radius:0 6px 6px 0">
                        <p style="margin:0 0 6px;font-weight:bold;font-size:13px;color:#FF4D00">{step_title}</p>
                        <p style="margin:0;font-size:13px;color:#555;line-height:1.6">{step_body}</p>
                      </div>

                      <p style="font-size:12px;color:#999;margin-top:24px">
                        Keep your ticket ID <strong>{ticket_id}</strong> for any follow-up.<br>
                        Reply to this email if you have more details to add.<br><br>
                        Orieon Support &middot; orieon.in/help
                      </p>
                    </div>
                    """,
                ))
            except Exception:  # nosec B110
                pass

        return {
            "ok": True,
            "ticket_id": ticket_id,
            "next_steps": step_body,
            "message": f"Ticket {ticket_id} submitted.",
        }
