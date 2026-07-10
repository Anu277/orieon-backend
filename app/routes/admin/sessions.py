"""Admin session management: login/refresh/logout/change-password + TOTP."""

import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...config import settings as app_settings
from ...database import get_db
from ...deps import log_admin_action
from ...models import AdminSession, AdminUser

router = APIRouter()


# ── Admin Session Management ─────────────────────────────────────────────────


class AdminLoginRequest(BaseModel):
    username: str
    password: str
    totp_code: str | None = None


@router.post("/login")
async def admin_login(body: AdminLoginRequest, request: Request, db: AsyncSession = Depends(get_db)):
    """Authenticate admin with username/password (+TOTP if enabled), returns a session token (30-min expiry)."""
    from ...auth_utils import verify_password

    ip = request.client.host if request.client else ""

    # Find admin user
    result = await db.execute(
        select(AdminUser).where(AdminUser.username == body.username.strip().lower())
    )
    admin = result.scalar_one_or_none()

    if not admin or not verify_password(body.password, admin.password_hash):
        # Log failed attempt
        from ...security import log_security_alert
        import asyncio
        asyncio.create_task(log_security_alert(
            alert_type="admin_auth_failure",
            severity="high",
            source_ip=ip,
            endpoint="/api/admin/login",
            details=f"Failed login for username: {body.username[:50]}",
        ))
        raise HTTPException(403, "Invalid username or password")

    if not admin.is_active:
        raise HTTPException(403, "Admin account is disabled")

    # Check 2FA if enabled
    if admin.totp_enabled and admin.totp_secret:
        import pyotp

        if not body.totp_code:
            from fastapi.responses import JSONResponse
            return JSONResponse(
                status_code=401,
                content={"detail": "2FA code required", "requires_2fa": True},
            )
        totp = pyotp.TOTP(admin.totp_secret)
        if not totp.verify(body.totp_code, valid_window=1):
            raise HTTPException(401, "Invalid 2FA code")

    # Create session token
    token = secrets.token_urlsafe(48)
    session_minutes = app_settings.ADMIN_SESSION_MINUTES
    expires = datetime.now(timezone.utc) + timedelta(minutes=session_minutes)

    session = AdminSession(
        admin_user_id=admin.id,
        token=token,
        ip_address=ip,
        expires_at=expires,
    )
    db.add(session)

    # Update last login
    admin.last_login = datetime.now(timezone.utc)
    await db.commit()

    await log_admin_action(request, "admin_login", f"User: {admin.username} from {ip}", db)

    # Discord #activity alert
    from ...discord import alert_admin_login
    ua = request.headers.get("user-agent", "")
    alert_admin_login(ip=ip, user_agent=ua)

    return {
        "token": token,
        "username": admin.username,
        "expires_at": expires.isoformat(),
        "expires_in": session_minutes * 60,
    }


@router.post("/refresh")
async def admin_refresh(request: Request, db: AsyncSession = Depends(get_db)):
    """Refresh an active admin session — extends by 30 minutes."""
    token = request.headers.get("x-admin-token", "")
    if not token:
        raise HTTPException(403, "No session token")

    result = await db.execute(select(AdminSession).where(AdminSession.token == token))
    session = result.scalar_one_or_none()
    if not session or session.expires_at < datetime.now(timezone.utc):
        raise HTTPException(403, "Session expired")

    session.expires_at = datetime.now(timezone.utc) + timedelta(minutes=30)
    session.last_activity = datetime.now(timezone.utc)
    await db.commit()

    return {"expires_at": session.expires_at.isoformat(), "expires_in": 1800}


@router.post("/logout")
async def admin_logout(request: Request, db: AsyncSession = Depends(get_db)):
    """Invalidate the current admin session."""
    token = request.headers.get("x-admin-token", "")
    if token:
        result = await db.execute(select(AdminSession).where(AdminSession.token == token))
        session = result.scalar_one_or_none()
        if session:
            await db.delete(session)
            await db.commit()
    await log_admin_action(request, "admin_logout", "", db)
    return {"ok": True}


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str


@router.post("/change-password")
async def admin_change_password(body: ChangePasswordRequest, request: Request, db: AsyncSession = Depends(get_db)):
    """Change admin password. Requires current password."""
    from ...auth_utils import verify_password, hash_password

    # Get current admin from session
    token = request.headers.get("x-admin-token", "")
    if not token:
        raise HTTPException(403, "No session token")
    sess_result = await db.execute(select(AdminSession).where(AdminSession.token == token))
    session = sess_result.scalar_one_or_none()
    if not session or not session.admin_user_id:
        raise HTTPException(403, "Invalid session")

    admin = await db.get(AdminUser, session.admin_user_id)
    if not admin:
        raise HTTPException(404, "Admin user not found")

    if not verify_password(body.current_password, admin.password_hash):
        raise HTTPException(403, "Current password is incorrect")

    if len(body.new_password) < 8:
        raise HTTPException(422, "New password must be at least 8 characters")

    admin.password_hash = hash_password(body.new_password)
    await db.commit()

    await log_admin_action(request, "admin_change_password", f"User: {admin.username}", db)
    return {"ok": True}


# ── Two-Factor Authentication (TOTP) ──────────────────────────────────────────


class TotpCodeRequest(BaseModel):
    totp_code: str


class TotpDisableRequest(BaseModel):
    totp_code: str
    password: str


async def _get_admin_from_session(request: Request, db: AsyncSession) -> AdminUser:
    """Helper: resolve the current admin user from the session token."""
    token = request.headers.get("x-admin-token", "")
    if not token:
        raise HTTPException(403, "No session token")
    sess_result = await db.execute(select(AdminSession).where(AdminSession.token == token))
    session = sess_result.scalar_one_or_none()
    if not session or not session.admin_user_id:
        raise HTTPException(403, "Invalid session")
    admin = await db.get(AdminUser, session.admin_user_id)
    if not admin:
        raise HTTPException(404, "Admin user not found")
    return admin


@router.post("/2fa/setup")
async def totp_setup(request: Request, db: AsyncSession = Depends(get_db)):
    """Generate a TOTP secret and return the provisioning URI for QR code scanning.
    Requires an active admin session. Does NOT enable 2FA yet — call /2fa/verify to confirm."""
    import pyotp

    admin = await _get_admin_from_session(request, db)

    if admin.totp_enabled:
        raise HTTPException(400, "2FA is already enabled. Disable it first to re-setup.")

    # Generate a fresh secret
    secret = pyotp.random_base32()
    admin.totp_secret = secret
    await db.commit()

    totp = pyotp.TOTP(secret)
    provisioning_uri = totp.provisioning_uri(name=admin.username, issuer_name="Orieon Admin")

    await log_admin_action(request, "2fa_setup_initiated", f"User: {admin.username}", db)

    return {
        "secret": secret,
        "otpauth_uri": provisioning_uri,
        "issuer": "Orieon Admin",
        "username": admin.username,
    }


@router.post("/2fa/verify")
async def totp_verify(body: TotpCodeRequest, request: Request, db: AsyncSession = Depends(get_db)):
    """Verify a TOTP code to confirm authenticator setup, then enable 2FA on the account."""
    import pyotp

    admin = await _get_admin_from_session(request, db)

    if admin.totp_enabled:
        raise HTTPException(400, "2FA is already enabled")

    if not admin.totp_secret:
        raise HTTPException(400, "No 2FA setup in progress. Call /2fa/setup first.")

    totp = pyotp.TOTP(admin.totp_secret)
    if not totp.verify(body.totp_code, valid_window=1):
        raise HTTPException(401, "Invalid 2FA code. Please try again.")

    admin.totp_enabled = True
    await db.commit()

    await log_admin_action(request, "2fa_enabled", f"User: {admin.username}", db)

    return {"ok": True, "message": "2FA has been enabled successfully."}


@router.post("/2fa/disable")
async def totp_disable(body: TotpDisableRequest, request: Request, db: AsyncSession = Depends(get_db)):
    """Disable 2FA. Requires a valid TOTP code and the admin password."""
    from ...auth_utils import verify_password
    import pyotp

    admin = await _get_admin_from_session(request, db)

    if not admin.totp_enabled:
        raise HTTPException(400, "2FA is not enabled")

    # Verify password
    if not verify_password(body.password, admin.password_hash):
        raise HTTPException(403, "Incorrect password")

    # Verify TOTP code
    totp = pyotp.TOTP(admin.totp_secret)
    if not totp.verify(body.totp_code, valid_window=1):
        raise HTTPException(401, "Invalid 2FA code")

    admin.totp_enabled = False
    admin.totp_secret = None
    await db.commit()

    await log_admin_action(request, "2fa_disabled", f"User: {admin.username}", db)

    return {"ok": True, "message": "2FA has been disabled."}


@router.get("/2fa/status")
async def totp_status(request: Request, db: AsyncSession = Depends(get_db)):
    """Check whether 2FA is enabled for the current admin user."""
    admin = await _get_admin_from_session(request, db)
    return {"totp_enabled": admin.totp_enabled}
