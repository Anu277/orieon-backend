"""Email verification: verify-email, resend-verification, verify-reset-code."""

import secrets
import string
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...config import settings as app_settings
from ...database import get_db
from ...db_concurrency import db_write_slot
from ...geo import get_client_ip
from ...security import log_security_alert
from ...email_service import send_verification_email
from ...models import License, User
from ...rate_limit_helper import require_rate_limit
from .schemas import ResendVerificationRequest, VerifyEmailRequest, VerifyResetCodeRequest

router = APIRouter()

_OTP_TTL_SECONDS = 600  # 10 minutes


async def _check_otp_not_expired(db: AsyncSession, user: User, expired_message: str) -> None:
    """Clears the OTP and raises 400 if it's older than 10 minutes."""
    if not user.verification_code_sent_at:
        return
    age = (datetime.now(timezone.utc) - user.verification_code_sent_at).total_seconds()
    if age > _OTP_TTL_SECONDS:
        user.verification_code = None
        user.verification_code_sent_at = None
        await db.commit()
        raise HTTPException(400, expired_message)


@router.post("/verify-email")
async def verify_email(body: VerifyEmailRequest, request: Request, db: AsyncSession = Depends(get_db)):
    ip = get_client_ip(request)

    # Per-email rate limit (configurable via env)
    email_key = f"verify:{body.email.lower()}"
    allowed_message = "Too many attempts. Try again in {retry_after} seconds."
    try:
        await require_rate_limit(email_key, app_settings.RL_VERIFY_EMAIL_PER_EMAIL_MAX, app_settings.RL_VERIFY_EMAIL_PER_EMAIL_WINDOW, allowed_message)
    except HTTPException:
        import asyncio
        asyncio.create_task(log_security_alert(
            alert_type="brute_force",
            severity="high",
            source_ip=ip,
            endpoint="/api/auth/verify-email",
            details=f"Verification code brute force on {body.email.lower()} — 5+ attempts in 10 min",
        ))
        raise

    async with db_write_slot():
        return await _verify_email_impl(body, db)


async def _verify_email_impl(body: VerifyEmailRequest, db: AsyncSession):
    result = await db.execute(select(User).where(User.email == body.email.lower()))
    user = result.scalar_one_or_none()
    if user is None:
        raise HTTPException(404, "User not found")

    if user.email_verified:
        return {"message": "Already verified"}

    await _check_otp_not_expired(db, user, "Verification code expired. Please request a new one.")

    import hmac as _hmac
    if not user.verification_code or not _hmac.compare_digest(user.verification_code, body.code):
        raise HTTPException(400, "Invalid verification code")

    user.email_verified = True
    user.verification_code = None
    user.verification_code_sent_at = None
    await db.commit()

    # Send welcome + trial activation email (fire-and-forget)
    import asyncio as _asyncio
    from ...email_service import send_welcome_trial_email
    from ...deps import get_free_trial_months as _get_trial_months
    lic = (await db.execute(
        select(License).where(License.user_id == user.id, License.is_revoked == False)
        .order_by(License.expires_at.desc())
    )).scalar_one_or_none()
    if lic:
        trial_months = await _get_trial_months(db)
        _asyncio.create_task(send_welcome_trial_email(
            user.email, user.name or "", trial_months, lic.expires_at.isoformat()
        ))

    return {"message": "Email verified successfully"}


@router.post("/resend-verification")
async def resend_verification(body: ResendVerificationRequest, request: Request, db: AsyncSession = Depends(get_db)):
    """Resend verification code to an unverified email."""
    ip = get_client_ip(request)
    email = body.email.lower().strip()

    user = (await db.execute(select(User).where(User.email == email))).scalar_one_or_none()
    if not user:
        # Don't reveal if email exists
        return {"message": "If the email exists, a new code has been sent."}

    if user.email_verified:
        return {"message": "Email is already verified."}

    # Generate new code — same format as signup (digits only)
    verification_code = "".join(secrets.choice(string.digits) for _ in range(app_settings.VERIFICATION_CODE_LENGTH))
    user.verification_code = verification_code
    user.verification_code_sent_at = datetime.now(timezone.utc)
    await db.commit()

    # Send email
    import asyncio
    asyncio.create_task(
        send_verification_email(user.email, verification_code, user.name or "")
    )

    return {"message": "If the email exists, a new code has been sent."}


@router.post("/verify-reset-code")
async def verify_reset_code(
    body: VerifyResetCodeRequest, db: AsyncSession = Depends(get_db)
):
    result = await db.execute(select(User).where(User.email == body.email.lower()))
    user = result.scalar_one_or_none()
    if user is None:
        raise HTTPException(400, "Invalid code")

    await _check_otp_not_expired(db, user, "Code expired. Please request a new one.")

    import hmac as _hmac
    if not user.verification_code or not _hmac.compare_digest(user.verification_code, body.code.strip()):
        raise HTTPException(400, "Invalid code")

    # Clear OTP — it's been consumed
    user.verification_code = None
    user.verification_code_sent_at = None
    await db.commit()

    # Return the reset token so the frontend can call /reset-password
    return {"token": user.reset_token}
