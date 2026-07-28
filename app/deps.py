"""Shared dependencies for route injection."""

import asyncio
import logging
from datetime import datetime, timezone

from fastapi import Depends, Header, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .config import settings
from .database import get_db
from .license_utils import verify_session_token
from .models import AdminAuditLog, AdminSession, Setting, User

logger = logging.getLogger("orieon.deps")


async def get_current_user(
    authorization: str = Header(...),
    db: AsyncSession = Depends(get_db),
) -> User:
    """Extract user from Bearer session token."""
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing bearer token")
    token = authorization[7:]
    claims = verify_session_token(token)
    if claims is None:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    user = await db.get(User, claims["sub"])
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    return user


async def require_admin(
    request: Request,
    x_admin_token: str = Header(default=""),
    db: AsyncSession = Depends(get_db),
):
    """Verify admin access via session token. Login endpoint is exempt (handled separately).
    Updates last_activity on valid session. Logs failed attempts."""
    from .geo import get_client_ip
    ip = get_client_ip(request)  # Use proper IP detection (respects CF-Connecting-IP, XFF)

    # Login endpoint doesn't need a session token (it creates one)
    if request.url.path == "/api/admin/login":
        request.state.admin_session_id = None
        return

    # In test/dev environment, localhost requests bypass auth entirely — no alerts fired
    # ONLY allow if DEPLOYMENT_ENV is explicitly set to "test" (must be changed from default "prod")
    if settings.DEPLOYMENT_ENV == "test" and ip in ("127.0.0.1", "::1", "localhost"):
        logger.info(f"Admin localhost bypass active (DEPLOYMENT_ENV=test). Real IP: {ip}")
        request.state.admin_session_id = "dev"
        return

    if not x_admin_token:
        await _log_failed_admin_auth(ip, "no_session_token")
        raise HTTPException(status_code=403, detail="Admin session required. Please sign in.")

    result = await db.execute(
        select(AdminSession).where(AdminSession.token == x_admin_token)
    )
    session = result.scalar_one_or_none()

    if not session:
        await _log_failed_admin_auth(ip, "invalid_token")
        raise HTTPException(status_code=403, detail="Invalid admin session")

    if session.expires_at < datetime.now(timezone.utc):
        await db.delete(session)
        await db.commit()
        await _log_failed_admin_auth(ip, "expired_token")
        raise HTTPException(status_code=403, detail="Session expired. Please sign in again.")

    # Update last activity
    session.last_activity = datetime.now(timezone.utc)
    await db.commit()

    # Store session_id on request state for audit logging
    request.state.admin_session_id = str(session.id)


_local_admin_auth_fail_cooldown: dict[str, float] = {}
_ADMIN_AUTH_FAIL_COOLDOWN_S = 60  # one alert per IP per minute max

async def _log_failed_admin_auth(ip: str, reason: str):
    """Log failed admin auth attempts as security alerts — rate-limited per IP."""
    import time
    from .redis_client import get_redis
    from .security import log_security_alert

    redis = get_redis()
    redis_ok = False
    if redis is not None:
        try:
            # SET NX EX: only succeeds (returns truthy) if the key didn't already
            # exist, so this is an atomic "haven't alerted for this IP recently" check.
            acquired = await redis.set(f"admincooldown:{ip}", "1", ex=_ADMIN_AUTH_FAIL_COOLDOWN_S, nx=True)
            redis_ok = True
            if not acquired:
                return
        except Exception:
            import logging
            logging.getLogger("orieon.deps").warning("[admin-cooldown] Redis error, falling back to local cooldown", exc_info=True)

    if not redis_ok:
        now = time.monotonic()
        if now - _local_admin_auth_fail_cooldown.get(ip, 0) < _ADMIN_AUTH_FAIL_COOLDOWN_S:
            return
        _local_admin_auth_fail_cooldown[ip] = now

    asyncio.create_task(log_security_alert(
        alert_type="admin_auth_failure",
        severity="high",
        source_ip=ip,
        endpoint="/api/admin/*",
        details=f"Failed admin auth: {reason}",
    ))


async def log_admin_action(
    request: Request,
    action: str,
    details: str = "",
    db: AsyncSession | None = None,
):
    """Log an admin action to the audit trail."""
    try:
        log = AdminAuditLog(
            session_id=getattr(request.state, 'admin_session_id', None),
            action=action,
            endpoint=request.url.path,
            details=details[:2000],
            ip_address=request.client.host if request.client else "",
        )
        if db is None:
            from .database import async_session
            async with async_session() as db:
                db.add(log)
                await db.commit()
        else:
            db.add(log)
            await db.commit()
    except Exception:  # nosec B110
        pass  # Don't let audit logging break requests


def require_app_client(request: Request, x_orieon_app_version: str = Header(default="")):
    """Rejects requests missing X-Orieon-App-Version when enforcement is enabled."""
    if not settings.ENFORCE_CLIENT_HEADER:
        return
    if not x_orieon_app_version or not x_orieon_app_version.strip():
        raise HTTPException(status_code=403, detail="Forbidden")


async def get_setting(db: AsyncSession, key: str, default: str = "") -> str:
    """Read a setting from DB, fall back to default."""
    row = await db.get(Setting, key)
    if row is not None:
        return row.value
    return default


async def get_max_devices(db: AsyncSession) -> int:
    val = await get_setting(db, "MAX_DEVICES_PER_USER", str(settings.DEFAULT_MAX_DEVICES))
    return int(val)


async def get_free_trial_months(db: AsyncSession) -> int:
    val = await get_setting(db, "FREE_TRIAL_MONTHS", str(settings.DEFAULT_FREE_TRIAL_MONTHS))
    return int(val)


async def get_max_trial_devices(db: AsyncSession) -> int:
    val = await get_setting(db, "MAX_TRIAL_DEVICES_PER_HWID", str(settings.DEFAULT_MAX_TRIAL_DEVICES_PER_HWID))
    return int(val)
