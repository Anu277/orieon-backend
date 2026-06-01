"""Admin routes: metrics, user management, code generation, settings, notifications."""

import logging
import secrets
import string
from datetime import datetime, timedelta, timezone

logger = logging.getLogger("orieon.admin")

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, field_validator
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings as app_settings
from ..database import get_db
from ..deps import require_admin, log_admin_action
from ..license_utils import sign_license
from ..models import (
    ActivationCode,
    AdminAuditLog,
    AdminSession,
    AdminUser,
    BenchmarkResult,
    Device,
    DeviceRemovalRequest,
    IssueReport,
    License,
    Notification,
    Payment,
    Plan,
    Review,
    SecurityAlert,
    Setting,
    Telemetry,
    User,
)

router = APIRouter(
    prefix="/api/admin", tags=["admin"], dependencies=[Depends(require_admin)]
)


# ── Admin Session Management ─────────────────────────────────────────────────


class AdminLoginRequest(BaseModel):
    username: str
    password: str
    totp_code: str | None = None


@router.post("/login")
async def admin_login(body: AdminLoginRequest, request: Request, db: AsyncSession = Depends(get_db)):
    """Authenticate admin with username/password (+TOTP if enabled), returns a session token (30-min expiry)."""
    from ..auth_utils import verify_password

    ip = request.client.host if request.client else ""

    # Find admin user
    result = await db.execute(
        select(AdminUser).where(AdminUser.username == body.username.strip().lower())
    )
    admin = result.scalar_one_or_none()

    if not admin or not verify_password(body.password, admin.password_hash):
        # Log failed attempt
        from ..security import log_security_alert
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
    from ..discord import alert_admin_login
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
    from ..auth_utils import verify_password, hash_password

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
    from ..auth_utils import verify_password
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


@router.get("/audit-log")
async def get_audit_log(
    limit: int = Query(50, le=500),
    db: AsyncSession = Depends(get_db),
):
    """View admin action audit trail."""
    result = await db.execute(
        select(AdminAuditLog)
        .where(AdminAuditLog.is_deleted == False)
        .order_by(AdminAuditLog.created_at.desc())
        .limit(limit)
    )
    logs = result.scalars().all()
    return {
        "logs": [
            {
                "id": str(l.id),
                "action": l.action,
                "endpoint": l.endpoint,
                "details": l.details,
                "ip_address": l.ip_address,
                "created_at": l.created_at.isoformat() if l.created_at else None,
            }
            for l in logs
        ]
    }


@router.delete("/audit-log/{log_id}")
async def delete_audit_log_entry(log_id: str, db: AsyncSession = Depends(get_db)):
    """Soft-delete a single audit log entry (preserves forensic record)."""
    import uuid as _uuid
    try:
        uid = _uuid.UUID(log_id)
    except ValueError:
        raise HTTPException(400, "Invalid log ID")
    log = await db.get(AdminAuditLog, uid)
    if not log:
        raise HTTPException(404, "Log entry not found")
    log.is_deleted = True
    await db.commit()
    return {"ok": True}


@router.delete("/audit-log")
async def clear_all_audit_logs(db: AsyncSession = Depends(get_db)):
    """Soft-delete all audit log entries (preserves forensic record)."""
    from sqlalchemy import update as sa_update
    result = await db.execute(
        sa_update(AdminAuditLog)
        .where(AdminAuditLog.is_deleted == False)
        .values(is_deleted=True)
    )
    await db.commit()
    return {"ok": True, "deleted": result.rowcount}


# ── Helpers ──────────────────────────────────────────────────────────────────


def generate_code() -> str:
    """Generate ORIEON-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX format code."""
    chars = string.ascii_uppercase + string.digits
    parts = [
        "".join(secrets.choice(chars) for _ in range(5))
        for _ in range(5)
    ]
    return "ORIEON-" + "-".join(parts)


# ── Schemas ──────────────────────────────────────────────────────────────────


class GenerateCodesRequest(BaseModel):
    count: int = 1
    tier: str = "premium"
    duration_days: int = 365
    source: str = "admin_manual"

    @field_validator('count')
    @classmethod
    def validate_count(cls, v: int) -> int:
        if v < 1 or v > 100:
            raise ValueError('count must be between 1 and 100')
        return v

    @field_validator('tier')
    @classmethod
    def validate_tier(cls, v: str) -> str:
        if v not in ('free_trial', 'premium'):
            raise ValueError('tier must be free_trial or premium')
        return v

    @field_validator('duration_days')
    @classmethod
    def validate_duration(cls, v: int) -> int:
        if v < 1 or v > 3650:
            raise ValueError('duration_days must be between 1 and 3650')
        return v


class UpdateSettingsRequest(BaseModel):
    settings: dict[str, str]


class BulkExtendRequest(BaseModel):
    extend_days: int
    target: str = "all_trial"  # "all_trial", "all", "premium"

    @field_validator('extend_days')
    @classmethod
    def validate_extend_days(cls, v: int) -> int:
        if v < 1 or v > 3650:
            raise ValueError('extend_days must be between 1 and 3650')
        return v

    @field_validator('target')
    @classmethod
    def validate_target(cls, v: str) -> str:
        if v not in ('all_trial', 'all', 'premium'):
            raise ValueError('target must be all_trial, all, or premium')
        return v


class ModifyLicenseRequest(BaseModel):
    action: str  # "revoke", "extend", "change_tier"
    extend_days: int = 0
    new_tier: str = ""

    @field_validator('action')
    @classmethod
    def validate_action(cls, v: str) -> str:
        if v not in ('revoke', 'extend', 'change_tier'):
            raise ValueError('action must be revoke, extend, or change_tier')
        return v

    @field_validator('new_tier')
    @classmethod
    def validate_new_tier(cls, v: str) -> str:
        if v and v not in ('free_trial', 'premium'):
            raise ValueError('new_tier must be free_trial or premium')
        return v

    @field_validator('extend_days')
    @classmethod
    def validate_extend_days(cls, v: int) -> int:
        if v < 0 or v > 3650:
            raise ValueError('extend_days must be between 0 and 3650')
        return v


class PushNotificationRequest(BaseModel):
    title: str
    message: str
    type: str = "info"
    target: str = "all"
    target_user_id: str | None = None
    expires_at: str | None = None

    @field_validator('type')
    @classmethod
    def validate_type(cls, v: str) -> str:
        if v not in ('info', 'warning', 'error', 'success'):
            raise ValueError('type must be info, warning, error, or success')
        return v

    @field_validator('target')
    @classmethod
    def validate_target(cls, v: str) -> str:
        if v not in ('all', 'specific_user'):
            raise ValueError('target must be all or specific_user')
        return v

    @field_validator('title')
    @classmethod
    def validate_title(cls, v: str) -> str:
        if not v.strip() or len(v) > 200:
            raise ValueError('title must be 1-200 characters')
        return v.strip()

    @field_validator('message')
    @classmethod
    def validate_message(cls, v: str) -> str:
        if not v.strip() or len(v) > 2000:
            raise ValueError('message must be 1-2000 characters')
        return v.strip()


# ── Routes ───────────────────────────────────────────────────────────────────


@router.get("/metrics")
async def get_metrics(db: AsyncSession = Depends(get_db)):
    now = datetime.now(timezone.utc)
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    week_ago = now - timedelta(days=7)
    month_ago = now - timedelta(days=30)

    total_users = (await db.execute(select(func.count()).select_from(User))).scalar()
    active_today = (
        await db.execute(
            select(func.count()).select_from(User).where(User.last_login >= today_start)
        )
    ).scalar()
    active_week = (
        await db.execute(
            select(func.count()).select_from(User).where(User.last_login >= week_ago)
        )
    ).scalar()
    active_month = (
        await db.execute(
            select(func.count()).select_from(User).where(User.last_login >= month_ago)
        )
    ).scalar()
    devices_count = (
        await db.execute(select(func.count()).select_from(Device))
    ).scalar()

    premium_count = (
        await db.execute(
            select(func.count())
            .select_from(License)
            .where(
                License.tier == "premium",
                License.is_revoked == False,
                License.expires_at > now,
            )
        )
    ).scalar()
    trial_count = (
        await db.execute(
            select(func.count())
            .select_from(License)
            .where(
                License.tier == "free_trial",
                License.is_revoked == False,
                License.expires_at > now,
            )
        )
    ).scalar()
    expired_trial = (
        await db.execute(
            select(func.count())
            .select_from(License)
            .where(
                License.tier == "free_trial",
                License.is_original == True,
                License.expires_at <= now,
            )
        )
    ).scalar()

    # Daily active users (last 30 days) — single query instead of 30 loops
    from sqlalchemy import text, cast, Date
    thirty_days_ago = today_start - timedelta(days=30)
    dau_result = await db.execute(
        text("""
            SELECT date_trunc('day', last_login)::date AS day, COUNT(*) AS count
            FROM users
            WHERE last_login >= :start
            GROUP BY day
            ORDER BY day DESC
        """),
        {"start": thirty_days_ago},
    )
    dau_map = {str(r.day): r.count for r in dau_result}
    daily_active = [
        {"date": (today_start - timedelta(days=i)).strftime("%Y-%m-%d"), "count": dau_map.get((today_start - timedelta(days=i)).strftime("%Y-%m-%d"), 0)}
        for i in range(30)
    ]

    # Database storage stats
    from sqlalchemy import text
    db_size = {}
    try:
        # Total database size
        total_size = (await db.execute(text(
            "SELECT pg_size_pretty(pg_database_size(current_database())) AS size"
        ))).scalar()
        db_size["total"] = total_size

        # Per-table sizes (top tables by size)
        table_sizes_result = await db.execute(text("""
            SELECT
                relname AS table_name,
                pg_size_pretty(pg_total_relation_size(relid)) AS total_size,
                pg_total_relation_size(relid) AS size_bytes,
                n_live_tup AS row_count
            FROM pg_stat_user_tables
            ORDER BY pg_total_relation_size(relid) DESC
            LIMIT 20
        """))
        db_size["tables"] = [
            {"table": r.table_name, "size": r.total_size, "size_bytes": r.size_bytes, "rows": r.row_count}
            for r in table_sizes_result
        ]
    except Exception:
        db_size = {"total": "unknown", "tables": []}

    return {
        "total_users": total_users,
        "active_today": active_today,
        "active_this_week": active_week,
        "active_this_month": active_month,
        "devices_registered": devices_count,
        "premium_users": premium_count,
        "trial_users": trial_count,
        "expired_trial_users": expired_trial,
        "daily_active": daily_active,
        "database": db_size,
    }


@router.get("/analytics")
async def get_analytics(db: AsyncSession = Depends(get_db)):
    """Google Analytics-style breakdown: countries, devices, OS, screens, etc."""

    # Top countries
    countries = (await db.execute(
        select(User.geo_country, func.count().label("count"))
        .where(User.geo_country != "", User.geo_country.isnot(None))
        .group_by(User.geo_country)
        .order_by(func.count().desc())
        .limit(20)
    )).all()

    # Top cities
    cities = (await db.execute(
        select(User.geo_city, User.geo_country, func.count().label("count"))
        .where(User.geo_city != "", User.geo_city.isnot(None))
        .group_by(User.geo_city, User.geo_country)
        .order_by(func.count().desc())
        .limit(20)
    )).all()

    # Top GPUs (from devices table)
    gpus = (await db.execute(
        select(Device.gpu_name, func.count().label("count"))
        .where(Device.gpu_name != "", Device.gpu_name.isnot(None))
        .group_by(Device.gpu_name)
        .order_by(func.count().desc())
        .limit(15)
    )).all()

    # Top CPUs
    cpus = (await db.execute(
        select(Device.cpu_model, func.count().label("count"))
        .where(Device.cpu_model != "", Device.cpu_model.isnot(None))
        .group_by(Device.cpu_model)
        .order_by(func.count().desc())
        .limit(15)
    )).all()

    # RAM distribution
    from sqlalchemy import case as sa_case
    ram_buckets = (await db.execute(
        select(
            sa_case(
                (Device.ram_mb < 4096, "< 4 GB"),
                (Device.ram_mb < 8192, "4-8 GB"),
                (Device.ram_mb < 16384, "8-16 GB"),
                (Device.ram_mb < 32768, "16-32 GB"),
                else_="32+ GB",
            ).label("bucket"),
            func.count().label("count"),
        )
        .where(Device.ram_mb > 0)
        .group_by("bucket")
        .order_by(func.count().desc())
    )).all()

    # Recent telemetry — extract screen, OS, timezone, language from payload
    from sqlalchemy.dialects.postgresql import JSONB as PG_JSONB
    recent_events = (await db.execute(
        select(Telemetry.payload)
        .where(Telemetry.event_type == "app_start")
        .order_by(Telemetry.server_date.desc())
        .limit(500)
    )).scalars().all()

    # Aggregate screen resolutions, timezones, languages from recent pings
    screens: dict[str, int] = {}
    timezones: dict[str, int] = {}
    languages: dict[str, int] = {}
    os_versions: dict[str, int] = {}
    app_versions: dict[str, int] = {}

    for payload in recent_events:
        if not payload or not isinstance(payload, dict):
            continue
        system = payload.get("system", {})
        if not system:
            continue

        # Screen
        sw = system.get("screen_width", 0)
        sh = system.get("screen_height", 0)
        if sw and sh:
            key = f"{sw}x{sh}"
            screens[key] = screens.get(key, 0) + 1

        # Timezone
        tz = system.get("timezone", "")
        if tz:
            timezones[tz] = timezones.get(tz, 0) + 1

        # Language
        lang = system.get("display_language", "")
        if lang:
            languages[lang] = languages.get(lang, 0) + 1

        # OS version
        osv = system.get("os_version", "")
        if osv:
            os_versions[osv] = os_versions.get(osv, 0) + 1

        # App version
        av = payload.get("app_version", "")
        if av:
            app_versions[av] = app_versions.get(av, 0) + 1

    def sorted_dict(d: dict, limit: int = 15) -> list:
        return [{"name": k, "count": v} for k, v in sorted(d.items(), key=lambda x: -x[1])[:limit]]

    return {
        "countries": [{"country": r.geo_country, "count": r.count} for r in countries],
        "cities": [{"city": r.geo_city, "country": r.geo_country, "count": r.count} for r in cities],
        "gpus": [{"name": r.gpu_name, "count": r.count} for r in gpus],
        "cpus": [{"name": r.cpu_model, "count": r.count} for r in cpus],
        "ram": [{"bucket": r.bucket, "count": r.count} for r in ram_buckets],
        "screens": sorted_dict(screens),
        "timezones": sorted_dict(timezones),
        "languages": sorted_dict(languages),
        "os_versions": sorted_dict(os_versions),
        "app_versions": sorted_dict(app_versions),
    }


@router.post("/generate-codes")
async def gen_codes(body: GenerateCodesRequest, db: AsyncSession = Depends(get_db)):
    codes = []
    for _ in range(body.count):
        code_str = generate_code()
        code = ActivationCode(
            code=code_str,
            tier=body.tier,
            duration_days=body.duration_days,
            source=body.source,
        )
        db.add(code)
        codes.append(code_str)
    await db.commit()
    return {"codes": codes}


@router.get("/settings")
async def get_settings(db: AsyncSession = Depends(get_db)):
    """List all settings as key-value pairs."""
    result = await db.execute(select(Setting))
    settings = result.scalars().all()
    rows = [{"key": s.key, "value": s.value} for s in settings]
    # Inject read-only env-based entries for the UI
    rows.append({"key": "PADDLE_SANDBOX", "value": "true" if app_settings.PADDLE_SANDBOX else "false"})
    rows.append({"key": "ENVIRONMENT", "value": "sandbox" if app_settings.PADDLE_SANDBOX else "production"})
    return {"settings": rows}


ALLOWED_SETTINGS_KEYS = {
    "FREE_TRIAL_MONTHS", "FREE_UNTIL_DATE", "MAX_DEVICES_PER_USER", "LICENSE_PREMIUM_DAYS", "MAX_TRIAL_DEVICES_PER_HWID",
    "PAYMENT_MODE", "FREE_TRIAL_ENABLED",
    "app_version", "app_min_version", "app_download_url", "app_release_notes", "app_release_date",
    # Rate limit overrides (RL_*)
    *(f"RL_{x}" for x in [
        "SIGNUP_MAX", "SIGNUP_WINDOW", "LOGIN_MAX", "LOGIN_WINDOW",
        "VERIFY_EMAIL_MAX", "VERIFY_EMAIL_WINDOW", "FORGOT_PASSWORD_MAX", "FORGOT_PASSWORD_WINDOW",
        "RESET_PASSWORD_MAX", "RESET_PASSWORD_WINDOW", "FEEDBACK_MAX", "FEEDBACK_WINDOW",
        "ISSUES_MAX", "ISSUES_WINDOW", "PAYMENT_CREATE_MAX", "PAYMENT_CREATE_WINDOW",
        "ADMIN_LOGIN_MAX", "ADMIN_LOGIN_WINDOW",
    ]),
}


@router.put("/settings")
async def update_settings(
    body: UpdateSettingsRequest, request: Request = None, db: AsyncSession = Depends(get_db)
):
    # Validate keys against whitelist
    invalid_keys = [k for k in body.settings if k not in ALLOWED_SETTINGS_KEYS]
    if invalid_keys:
        raise HTTPException(400, f"Invalid settings keys: {', '.join(invalid_keys)}")

    for key, value in body.settings.items():
        # Validate value is reasonable (max 255 chars, no control characters)
        if len(str(value)) > 255:
            raise HTTPException(400, f"Value too long for key: {key}")
        # Rate limit values must be positive integers in a sane range
        if key.startswith("RL_"):
            try:
                rl_val = int(value)
                if not (1 <= rl_val <= 100_000):
                    raise HTTPException(400, f"{key} must be between 1 and 100000")
            except (ValueError, TypeError):
                raise HTTPException(400, f"{key} must be an integer")
        existing = await db.get(Setting, key)
        if existing:
            existing.value = str(value)
        else:
            db.add(Setting(key=key, value=str(value)))
    await db.commit()

    # If any rate limit keys were updated, reload the rate limiter
    rl_keys = {k: v for k, v in body.settings.items() if k.startswith("RL_")}
    if rl_keys:
        from ..security import reload_rate_limits
        reload_rate_limits(rl_keys)

    # Audit log — group update keys into a human-readable summary
    update_keys = list(body.settings.keys())
    if any(k.startswith("app_") for k in update_keys):
        action = "app_update_settings"
        details = f"App update config changed: {', '.join(f'{k}={v}' for k, v in body.settings.items() if k.startswith('app_'))}"
    elif any(k.startswith("RL_") for k in update_keys):
        action = "rate_limits_updated"
        details = f"Rate limits updated: {', '.join(update_keys)}"
    else:
        action = "settings_updated"
        details = f"Keys: {', '.join(f'{k}={v}' for k, v in body.settings.items())}"
    await log_admin_action(request, action, details, db)

    return {"ok": True, "updated": list(body.settings.keys())}


@router.post("/bulk-extend")
async def bulk_extend(body: BulkExtendRequest, db: AsyncSession = Depends(get_db)):
    now = datetime.now(timezone.utc)
    query = select(License).where(License.is_revoked == False)

    if body.target == "all_trial":
        query = query.where(License.tier == "free_trial")
    elif body.target == "premium":
        query = query.where(License.tier == "premium")
    # "all" = no filter

    result = await db.execute(query)
    licenses = result.scalars().all()

    count = 0
    for lic in licenses:
        lic.expires_at = lic.expires_at + timedelta(days=body.extend_days)
        # Re-sign the license with new expiry
        lic.license_key = sign_license(
            str(lic.user_id), lic.hardware_id, lic.tier, lic.expires_at
        )
        count += 1

    await db.commit()
    return {"ok": True, "licenses_updated": count}


@router.put("/license/{license_id}")
async def modify_license(
    license_id: str, body: ModifyLicenseRequest, db: AsyncSession = Depends(get_db)
):
    lic = await db.get(License, license_id)
    if lic is None:
        raise HTTPException(404, "License not found")

    if body.action == "revoke":
        lic.is_revoked = True
    elif body.action == "extend":
        lic.expires_at = lic.expires_at + timedelta(days=body.extend_days)
        lic.license_key = sign_license(
            str(lic.user_id), lic.hardware_id, lic.tier, lic.expires_at
        )
    elif body.action == "change_tier":
        lic.tier = body.new_tier
        lic.license_key = sign_license(
            str(lic.user_id), lic.hardware_id, lic.tier, lic.expires_at
        )
    else:
        raise HTTPException(400, f"Unknown action: {body.action}")

    await db.commit()
    return {"ok": True, "license_id": str(lic.id), "action": body.action}


@router.post("/notifications")
async def push_notification(
    body: PushNotificationRequest, request: Request = None, db: AsyncSession = Depends(get_db)
):
    expires_at = None
    if body.expires_at:
        try:
            expires_at = datetime.fromisoformat(body.expires_at.replace("Z", "+00:00"))
        except ValueError:
            pass

    notif = Notification(
        title=body.title,
        message=body.message,
        type=body.type,
        target=body.target,
        target_user_id=body.target_user_id,
        expires_at=expires_at,
    )
    db.add(notif)
    await db.commit()
    await log_admin_action(request, "notification_pushed", f"[{body.type}] '{body.title}' → {body.target}", db)
    return {"ok": True, "notification_id": str(notif.id)}


@router.get("/notifications")
async def list_notifications(
    limit: int = Query(50, le=200),
    db: AsyncSession = Depends(get_db),
):
    """List notifications for the admin panel — excludes per-user system notifications."""
    result = await db.execute(
        select(Notification)
        .where(Notification.target.in_(["all", "premium", "trial", "admin_only"]))
        .order_by(Notification.created_at.desc())
        .limit(limit)
    )
    notifs = result.scalars().all()
    return {
        "notifications": [
            {
                "id": str(n.id),
                "title": n.title,
                "message": n.message,
                "type": n.type,
                "target": n.target,
                "target_user_id": str(n.target_user_id) if n.target_user_id else None,
                "created_at": n.created_at.isoformat() if n.created_at else None,
                "expires_at": n.expires_at.isoformat() if n.expires_at else None,
            }
            for n in notifs
        ]
    }


@router.delete("/notifications/{notification_id}")
async def delete_notification(notification_id: str, db: AsyncSession = Depends(get_db)):
    """Delete a notification."""
    notif = await db.get(Notification, notification_id)
    if not notif:
        raise HTTPException(404, "Notification not found")
    await db.delete(notif)
    await db.commit()
    return {"ok": True}


@router.get("/users/{user_id}/benchmark")
async def get_user_benchmark(user_id: str, db: AsyncSession = Depends(get_db)):
    """Get benchmark results for a specific user."""
    from ..models import BenchmarkResult, Device
    # Find all devices for this user
    dev_result = await db.execute(select(Device).where(Device.user_id == user_id))
    devices = dev_result.scalars().all()
    hw_ids = [d.hardware_id for d in devices if d.hardware_id]
    if not hw_ids:
        return {"benchmarks": []}

    bench_result = await db.execute(
        select(BenchmarkResult)
        .where(BenchmarkResult.hardware_id.in_(hw_ids))
        .order_by(BenchmarkResult.benchmark_date.desc())
    )
    benchmarks = bench_result.scalars().all()
    out = []
    for b in benchmarks:
        r = b.results or {}
        out.append({
            "hardware_id": b.hardware_id[:12] + "...",
            "cpu_model": r.get("cpu_model", ""),
            "gpu_name": r.get("gpu_name", ""),
            "gpu_vram_mb": r.get("gpu_vram_mb", 0),
            "ram_mb": r.get("ram_mb", 0),
            "device_model": r.get("device_model", ""),
            "whisper_small_rtf": b.whisper_small_rtf,
            "whisper_small_cpu_rtf": r.get("whisper_small_cpu_rtf"),
            "whisper_small_gpu_rtf": r.get("whisper_small_gpu_rtf"),
            "whisper_large_cpu_rtf": r.get("whisper_large_cpu_rtf"),
            "whisper_large_gpu_rtf": r.get("whisper_large_gpu_rtf"),
            "whisper_medium_rtf": r.get("whisper_medium_rtf"),
            "llm_tokens_per_sec": r.get("llm_tokens_per_sec"),
            "translate_sentences_per_sec": r.get("translate_sentences_per_sec"),
            "benchmark_date": b.benchmark_date.isoformat() if b.benchmark_date else None,
        })
    return {"benchmarks": out}


@router.get("/users")
async def list_users(
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=200),
    search: str = Query(""),
    tier: str = Query(""),
    db: AsyncSession = Depends(get_db),
):
    query = select(User)
    if search:
        # Escape LIKE wildcards to prevent wildcard injection (%, _)
        safe_search = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        query = query.where(User.email.ilike(f"%{safe_search}%"))

    # Count total
    count_q = select(func.count()).select_from(query.subquery())
    total = (await db.execute(count_q)).scalar()

    # Paginate
    query = (
        query.order_by(User.created_at.desc())
        .offset((page - 1) * per_page)
        .limit(per_page)
    )
    result = await db.execute(query)
    users = result.scalars().all()

    user_list = []
    for u in users:
        # Get latest license
        lic_result = await db.execute(
            select(License)
            .where(License.user_id == u.id, License.is_revoked == False)
            .order_by(License.expires_at.desc())
            .limit(1)
        )
        lic = lic_result.scalar_one_or_none()

        if tier and lic and lic.tier != tier:
            continue
        if tier and lic is None:
            continue

        dev_count = (await db.execute(
            select(func.count()).select_from(Device).where(Device.user_id == u.id)
        )).scalar() or 0

        user_list.append(
            {
                "id": str(u.id),
                "email": u.email,
                "name": u.name,
                "country": u.country,
                "email_verified": u.email_verified,
                "first_login": u.first_login.isoformat() if u.first_login else None,
                "last_login": u.last_login.isoformat() if u.last_login else None,
                "signup_ip": u.signup_ip,
                "last_login_ip": u.last_login_ip,
                "geo_country": u.geo_country or u.country or "",
                "geo_city": u.geo_city,
                "created_at": u.created_at.isoformat() if u.created_at else None,
                "license_tier": lic.tier if lic else None,
                "license_expires": lic.expires_at.isoformat() if lic else None,
                "license_days_left": max(0, (lic.expires_at.replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days) if lic and lic.expires_at else None,
                "devices_count": dev_count,
            }
        )

    return {"total": total, "page": page, "per_page": per_page, "users": user_list}


# ── Security Alerts ─────────────────────────────────────────────────────────


@router.get("/security-alerts")
async def get_security_alerts(
    db: AsyncSession = Depends(get_db),
    severity: str = Query(None),
    alert_type: str = Query(None),
    resolved: bool = Query(None),
    limit: int = Query(50, le=200),
):
    """View security alerts enriched with user/device info via hardware_id join."""
    from sqlalchemy.orm import aliased
    query = select(SecurityAlert).order_by(SecurityAlert.created_at.desc())
    if severity:
        query = query.where(SecurityAlert.severity == severity)
    if alert_type:
        query = query.where(SecurityAlert.alert_type == alert_type)
    if resolved is not None:
        query = query.where(SecurityAlert.resolved == resolved)
    query = query.limit(limit)

    result = await db.execute(query)
    alerts = result.scalars().all()

    # Collect unique hardware_ids to batch-lookup device + user info
    hw_ids = {a.device_id for a in alerts if a.device_id}
    device_map: dict[str, dict] = {}
    if hw_ids:
        dev_result = await db.execute(
            select(Device, User)
            .join(User, Device.user_id == User.id)
            .where(Device.hardware_id.in_(hw_ids))
        )
        for dev, user in dev_result.all():
            if dev.hardware_id not in device_map:
                device_map[dev.hardware_id] = {
                    "email": user.email,
                    "user_name": user.name or "",
                    "device_name": dev.device_name or "",
                    "cpu": dev.cpu_model or "",
                    "gpu": dev.gpu_name or "",
                    "country": user.geo_country or user.country or "",
                    "city": user.geo_city or "",
                }

        # Also fetch the active license tier per hardware_id
        lic_result = await db.execute(
            select(License.hardware_id, License.tier, License.expires_at)
            .where(License.hardware_id.in_(hw_ids))
            .where(License.is_revoked == False)
            .order_by(License.expires_at.desc())
        )
        for hw_id, tier, expires_at in lic_result.all():
            if hw_id in device_map and "plan" not in device_map[hw_id]:
                device_map[hw_id]["plan"] = tier or ""
                device_map[hw_id]["plan_expiry"] = expires_at.isoformat() if expires_at else None

    return {
        "count": len(alerts),
        "alerts": [
            {
                "id": str(a.id),
                "alert_type": a.alert_type,
                "severity": a.severity,
                "source_ip": a.source_ip,
                "device_id": a.device_id,
                "endpoint": a.endpoint,
                "details": a.details,
                "request_body": a.request_body,
                "created_at": a.created_at.isoformat() if a.created_at else None,
                "resolved": a.resolved,
                # enriched
                **(device_map.get(a.device_id, {}) if a.device_id else {}),
            }
            for a in alerts
        ],
    }


@router.get("/security-alerts/legend")
async def security_alerts_legend():
    """Explains every alert type, severity level, and what action to take."""
    return {
        "alert_types": {
            "tampered_signature": {
                "severity": "critical",
                "meaning": "The HMAC signature on a request (review/issue) was invalid. Someone modified the request between the app and server.",
                "causes": [
                    "Cracked/modified version of Orieon",
                    "Man-in-the-middle attack intercepting requests",
                    "Someone crafting fake API requests manually",
                ],
                "action": "Check device_id. If same device repeats — revoke their license. If different devices from same IP — potential attacker.",
            },
            "expired_replay": {
                "severity": "high",
                "meaning": "A signed request arrived with a timestamp outside the allowed window (>60 seconds old). Someone may be replaying captured requests.",
                "causes": [
                    "User's system clock is badly out of sync (harmless)",
                    "Captured network traffic being replayed (attack)",
                    "Slow network caused the request to arrive late (harmless)",
                ],
                "action": "One-off = harmless clock drift, ignore. Repeated from same device/IP = replay attack, revoke license.",
            },
            "rate_limit": {
                "severity": "medium",
                "meaning": "A device or IP exceeded the allowed number of requests in a time window. Already blocked automatically.",
                "causes": [
                    "Bot/scraper hitting your API",
                    "Brute-force attempt (automated)",
                    "Buggy client sending duplicate requests (harmless)",
                ],
                "action": "Already handled — requests are rejected. Monitor if same IP persists across days. Usually safe to ignore.",
            },
            "brute_force": {
                "severity": "medium to high",
                "meaning": "Multiple failed login/verification attempts from the same IP or email. Someone is guessing passwords or verification codes.",
                "causes": [
                    "User forgot their password and keeps trying (harmless)",
                    "Automated credential stuffing attack",
                    "Verification code guessing (6-digit = 1M combos, rate limit makes this impractical)",
                ],
                "action": "Medium = user struggling, ignore. High (5+ attempts) = potential attack. Check if the email is a real user. Rate limiter already blocks them.",
            },
            "admin_auth_failure": {
                "severity": "high",
                "meaning": "Failed login attempt to the admin panel. Someone tried to access your admin dashboard with wrong credentials.",
                "causes": [
                    "You mistyped your own password",
                    "Someone discovered /api/admin/login and is trying to break in",
                ],
                "action": "If it's your own IP — ignore. Unknown IP with repeated attempts = attacker probing your admin panel. Consider enabling 2FA.",
            },
            "client_tamper": {
                "severity": "critical",
                "meaning": "The Orieon desktop app itself detected tampering and reported it. The app's integrity checks found something wrong.",
                "causes": [
                    "User modified app files (cracking attempt)",
                    "Antivirus quarantined/modified a file (false positive)",
                    "DevTools were opened in production build",
                    "App binary was patched or replaced",
                ],
                "action": "Check the 'reason' field in details. DevTools = curiosity (low risk). Modified binary = cracking attempt, revoke license.",
            },
        },
        "severity_levels": {
            "critical": {
                "color": "#FF0000",
                "meaning": "Active attack or confirmed tampering. Requires immediate attention.",
                "examples": ["tampered_signature", "client_tamper"],
            },
            "high": {
                "color": "#FF8C00",
                "meaning": "Suspicious activity that could be an attack. Review within 24 hours.",
                "examples": ["expired_replay", "admin_auth_failure", "brute_force (repeated)"],
            },
            "medium": {
                "color": "#FFD700",
                "meaning": "Automated protection triggered. Usually safe to ignore unless pattern repeats.",
                "examples": ["rate_limit", "brute_force (single)"],
            },
        },
        "quick_guide": {
            "1_check_count": "Use /security-alerts/repeat-offenders to find devices/IPs with multiple alerts",
            "2_investigate": "Same device + critical alerts = cracked app. Same IP + many alerts = attacker.",
            "3_take_action": "Revoke license via PUT /api/admin/license/{id} or just monitor.",
            "4_resolve": "Mark handled alerts as resolved via PUT /api/admin/security-alerts/{id}/resolve",
        },
    }


@router.get("/security-alerts/repeat-offenders")
async def repeat_offenders(db: AsyncSession = Depends(get_db), min_count: int = Query(2, ge=1)):
    """Group security alerts by device_id and source_ip to find repeat offenders."""

    # Group by device_id (where not empty)
    device_query = (
        select(
            SecurityAlert.device_id,
            func.count().label("alert_count"),
            func.max(SecurityAlert.created_at).label("last_seen"),
            func.array_agg(SecurityAlert.alert_type.distinct()).label("alert_types"),
            func.max(SecurityAlert.severity).label("max_severity"),
        )
        .where(SecurityAlert.device_id != "", SecurityAlert.device_id.isnot(None))
        .group_by(SecurityAlert.device_id)
        .having(func.count() >= min_count)
        .order_by(func.count().desc())
        .limit(50)
    )
    device_result = await db.execute(device_query)
    device_rows = device_result.all()

    # Group by source_ip
    ip_query = (
        select(
            SecurityAlert.source_ip,
            func.count().label("alert_count"),
            func.max(SecurityAlert.created_at).label("last_seen"),
            func.array_agg(SecurityAlert.alert_type.distinct()).label("alert_types"),
            func.max(SecurityAlert.severity).label("max_severity"),
        )
        .where(SecurityAlert.source_ip != "", SecurityAlert.source_ip.isnot(None))
        .group_by(SecurityAlert.source_ip)
        .having(func.count() >= min_count)
        .order_by(func.count().desc())
        .limit(50)
    )
    ip_result = await db.execute(ip_query)
    ip_rows = ip_result.all()

    return {
        "by_device": [
            {
                "device_id": r.device_id,
                "alert_count": r.alert_count,
                "last_seen": r.last_seen.isoformat() if r.last_seen else None,
                "alert_types": r.alert_types or [],
                "max_severity": r.max_severity,
            }
            for r in device_rows
        ],
        "by_ip": [
            {
                "source_ip": r.source_ip,
                "alert_count": r.alert_count,
                "last_seen": r.last_seen.isoformat() if r.last_seen else None,
                "alert_types": r.alert_types or [],
                "max_severity": r.max_severity,
            }
            for r in ip_rows
        ],
    }


@router.put("/security-alerts/{alert_id}/resolve")
async def resolve_alert(alert_id: str, db: AsyncSession = Depends(get_db)):
    alert = await db.get(SecurityAlert, alert_id)
    if not alert:
        raise HTTPException(404, "Alert not found")
    alert.resolved = True
    await db.commit()
    return {"ok": True}


# ── Reviews & Issues (admin view) ───────────────────────────────────────────


@router.get("/reviews")
async def get_reviews(db: AsyncSession = Depends(get_db), limit: int = Query(50, le=200)):
    result = await db.execute(select(Review).order_by(Review.created_at.desc()).limit(limit))
    reviews = result.scalars().all()
    return {
        "count": len(reviews),
        "reviews": [
            {
                "id": str(r.id),
                "device_id": r.device_id,
                "rating": r.rating,
                "review": r.review,
                "feedback": r.feedback,
                "created_at": r.created_at.isoformat() if r.created_at else None,
                "ip_address": r.ip_address,
            }
            for r in reviews
        ],
    }


@router.get("/issues")
async def get_issues(
    db: AsyncSession = Depends(get_db),
    resolved: bool = Query(None),
    ticket_only: bool = Query(False),   # True = support tickets only, False = all
    category: str = Query(None),        # filter by category e.g. lost_device
    limit: int = Query(50, le=200),
    offset: int = Query(0),
):
    """Get issue reports / support tickets. Use ticket_only=true for support tickets."""
    query = select(IssueReport).order_by(IssueReport.created_at.desc())
    if resolved is not None:
        query = query.where(IssueReport.resolved == resolved)
    if ticket_only:
        # Support tickets always have a ticket_id
        query = query.where(IssueReport.ticket_id != None)
    if category:
        query = query.where(IssueReport.category == category)
    result = await db.execute(query.offset(offset).limit(limit))
    issues = result.scalars().all()

    DEVICE_REMOVAL_CATEGORIES = {'lost_device', 'switch_device', 'broken_device'}

    return {
        "count": len(issues),
        "issues": [
            {
                "id": str(i.id),
                "ticket_id": i.ticket_id or None,
                "is_support_ticket": bool(i.ticket_id),
                "user_id": str(i.user_id) if i.user_id else None,
                "user_email": i.user_email or "",
                "device_id": i.device_id,
                "category": i.category,
                "description": i.description,
                "context": i.context,
                "admin_notes": i.admin_notes or "",
                "logs": i.logs[:500] if i.logs else "",
                "logs_full_length": len(i.logs) if i.logs else 0,
                "image_url": i.image_url or None,
                "created_at": i.created_at.isoformat() if i.created_at else None,
                "ip_address": i.ip_address,
                "resolved": i.resolved,
                "needs_device_removal": i.category in DEVICE_REMOVAL_CATEGORIES,
            }
            for i in issues
        ],
    }


class ResolveIssueRequest(BaseModel):
    admin_notes: str = ""
    # For device removal tickets — pass device_id to remove + plan duration for cooldown
    remove_device_id: str = ""       # DB Device.id to remove (optional)
    plan_duration_days: int = 365    # for cooldown calculation


@router.put("/issues/{issue_id}/resolve")
async def resolve_issue(
    issue_id: str,
    body: ResolveIssueRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Resolve an issue/ticket. If it's a device removal ticket and remove_device_id is provided,
    also removes the device and sets the cooldown on the user.
    """
    issue = await db.get(IssueReport, issue_id)
    if not issue:
        raise HTTPException(404, "Issue not found")

    issue.resolved = True
    if body.admin_notes:
        issue.admin_notes = body.admin_notes

    removed_device_info = None

    # If this is a device removal ticket and admin provided a device to remove
    if body.remove_device_id and issue.category in {'lost_device', 'switch_device', 'broken_device'}:
        result = await db.execute(select(Device).where(Device.id == body.remove_device_id))
        device = result.scalars().first()
        if device:
            user = await db.get(User, device.user_id)

            # Revoke active licenses for this device
            lic_result = await db.execute(
                select(License).where(
                    License.user_id == device.user_id,
                    License.hardware_id == device.hardware_id,
                    License.is_revoked == False,
                )
            )
            for lic in lic_result.scalars().all():
                lic.is_revoked = True

            # Set removal cooldown
            now = datetime.now(timezone.utc)
            cooldown_days = 30 if body.plan_duration_days <= 31 else 90
            if user:
                user.device_removal_locked_until = now + timedelta(days=cooldown_days)

            removed_device_info = {
                "hardware_id": device.hardware_id,
                "cooldown_days": cooldown_days,
            }
            issue.admin_notes = (issue.admin_notes or "") + f" | Device {device.hardware_id[:12]}... removed. Cooldown: {cooldown_days}d."

            await db.delete(device)
            logger.info(f"resolve_issue: removed device={body.remove_device_id} for ticket={issue.ticket_id} user={getattr(user, 'email', '?')}")

    await db.commit()
    return {"ok": True, "removed_device": removed_device_info}


@router.get("/issues/{issue_id}/logs")
async def get_issue_logs(issue_id: str, db: AsyncSession = Depends(get_db)):
    """Get full log contents for an issue report."""
    issue = await db.get(IssueReport, issue_id)
    if not issue:
        raise HTTPException(404, "Issue not found")
    return {"device_id": issue.device_id, "ticket_id": issue.ticket_id, "logs": issue.logs, "image_url": issue.image_url or None}


@router.get("/tickets")
async def get_support_tickets(
    db: AsyncSession = Depends(get_db),
    resolved: bool = Query(None),
    category: str = Query(None),
    limit: int = Query(50, le=200),
    offset: int = Query(0),
):
    """Shortcut: support tickets only (has ticket_id). Same as /issues?ticket_only=true."""
    query = select(IssueReport).where(IssueReport.ticket_id != None).order_by(IssueReport.created_at.desc())
    if resolved is not None:
        query = query.where(IssueReport.resolved == resolved)
    if category:
        query = query.where(IssueReport.category == category)

    total_result = await db.execute(select(func.count()).select_from(IssueReport).where(IssueReport.ticket_id != None))
    total = total_result.scalar()

    result = await db.execute(query.offset(offset).limit(limit))
    tickets = result.scalars().all()

    DEVICE_REMOVAL_CATEGORIES = {'lost_device', 'switch_device', 'broken_device'}

    # For device removal tickets, also fetch user's registered devices
    ticket_list = []
    for t in tickets:
        entry = {
            "id": str(t.id),
            "ticket_id": t.ticket_id,
            "user_id": str(t.user_id) if t.user_id else None,
            "user_email": t.user_email or "",
            "category": t.category,
            "description": t.description,
            "admin_notes": t.admin_notes or "",
            "created_at": t.created_at.isoformat() if t.created_at else None,
            "resolved": t.resolved,
            "needs_device_removal": t.category in DEVICE_REMOVAL_CATEGORIES,
            "devices": [],
        }
        # For device removal tickets, fetch user's devices so admin can pick which to remove
        if t.category in DEVICE_REMOVAL_CATEGORIES and t.user_id:
            dev_result = await db.execute(
                select(Device).where(Device.user_id == t.user_id).order_by(Device.last_seen.desc())
            )
            entry["devices"] = [
                {
                    "id": str(d.id),
                    "hardware_id": d.hardware_id,
                    "hardware_id_short": f"{d.hardware_id[:10]}...{d.hardware_id[-6:]}",
                    "cpu_model": d.cpu_model or "Unknown",
                    "last_seen": d.last_seen.isoformat() if d.last_seen else None,
                    "registered_at": d.registered_at.isoformat() if d.registered_at else None,
                }
                for d in dev_result.scalars().all()
            ]
        ticket_list.append(entry)

    return {"total": total, "count": len(ticket_list), "tickets": ticket_list}


# ── Payments ─────────────────────────────────────────────────────────────────


@router.get("/payments")
async def get_payments(
    db: AsyncSession = Depends(get_db),
    status: str = Query(None),
    user_email: str = Query(None),
    limit: int = Query(50, le=200),
):
    """View all payment records with filtering."""
    query = select(Payment).order_by(Payment.created_at.desc())
    if status:
        query = query.where(Payment.status == status)
    if user_email:
        # Escape LIKE wildcards to prevent wildcard injection (%, _)
        safe_email = user_email.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        query = query.where(Payment.user_email.ilike(f"%{safe_email}%"))
    result = await db.execute(query.limit(limit))
    payments = result.scalars().all()
    return {
        "count": len(payments),
        "payments": [
            {
                "id": str(p.id),
                "user_id": str(p.user_id) if p.user_id else None,
                "user_email": p.user_email,
                "hardware_id": p.hardware_id,
                "razorpay_order_id": p.razorpay_order_id,
                "razorpay_payment_id": p.razorpay_payment_id,
                "plan": p.plan,
                "amount": p.amount,
                "currency": p.currency,
                "status": p.status,
                "activation_code": p.activation_code,
                "license_id": str(p.license_id) if p.license_id else None,
                "ip_address": p.ip_address,
                "created_at": p.created_at.isoformat() if p.created_at else None,
                "captured_at": p.captured_at.isoformat() if p.captured_at else None,
            }
            for p in payments
        ],
    }


# ── Devices (with subscription status) ──────────────────────────────────────


@router.get("/devices")
async def get_devices(
    db: AsyncSession = Depends(get_db),
    user_id: str = Query(None),
    hardware_id: str = Query(None),
    limit: int = Query(50, le=200),
):
    """View devices with their active subscription status."""
    query = select(Device).order_by(Device.last_seen.desc())
    if user_id:
        query = query.where(Device.user_id == user_id)
    if hardware_id:
        query = query.where(Device.hardware_id == hardware_id)
    result = await db.execute(query.limit(limit))
    devices = result.scalars().all()

    now = datetime.now(timezone.utc)

    # Batch-fetch the best active license per user (account-level, premium over free_trial).
    # Avoids one query per device when a user has several devices.
    from sqlalchemy import case as sa_case
    user_ids = list({d.user_id for d in devices})
    best_lic_by_user: dict = {}
    if user_ids:
        lic_rows = await db.execute(
            select(License).where(
                License.user_id.in_(user_ids),
                License.is_revoked == False,
                License.expires_at > now,
            ).order_by(
                sa_case((License.tier != "free_trial", 0), else_=1),
                License.expires_at.desc(),
            )
        )
        for lic in lic_rows.scalars().all():
            # First seen per user wins (ordering already puts the best license first)
            best_lic_by_user.setdefault(lic.user_id, lic)

    device_list = []
    for d in devices:
        active_lic = best_lic_by_user.get(d.user_id)

        # Get user email
        user = await db.get(User, d.user_id)

        device_list.append({
            "id": str(d.id),
            "user_id": str(d.user_id),
            "user_email": user.email if user else "",
            "hardware_id": d.hardware_id,
            "device_name": d.device_name,
            "cpu_model": d.cpu_model,
            "gpu_name": d.gpu_name,
            "ram_mb": d.ram_mb,
            "last_seen": d.last_seen.isoformat() if d.last_seen else None,
            "last_ip": d.last_ip,
            "registered_at": d.registered_at.isoformat() if d.registered_at else None,
            # Subscription status
            "subscribed": active_lic is not None,
            "subscription_tier": active_lic.tier if active_lic else None,
            "subscription_expires": active_lic.expires_at.isoformat() if active_lic else None,
        })

    return {"count": len(device_list), "devices": device_list}


class AdminRemoveDeviceRequest(BaseModel):
    ticket_id: str = ""   # reference support ticket
    plan_duration_days: int = 365  # used to determine cooldown period


@router.delete("/devices/{device_id}")
async def admin_remove_device(
    device_id: str,
    body: AdminRemoveDeviceRequest,
    db: AsyncSession = Depends(get_db),
    _=Depends(require_admin),
):
    """
    Admin removes a device after reviewing support ticket.
    Sets a removal cooldown on the user:
      - Plan <= 31 days (monthly): locked for 30 days
      - Plan > 31 days (yearly/longer): locked for 90 days
    """
    result = await db.execute(select(Device).where(Device.id == device_id))
    device = result.scalars().first()
    if not device:
        raise HTTPException(404, "Device not found")

    user = await db.get(User, device.user_id)
    if not user:
        raise HTTPException(404, "User not found")

    # Revoke any active license for this device
    lic_result = await db.execute(
        select(License).where(
            License.user_id == device.user_id,
            License.hardware_id == device.hardware_id,
            License.is_revoked == False,
        )
    )
    for lic in lic_result.scalars().all():
        lic.is_revoked = True
        logger.info(f"admin_remove_device: revoked license={lic.id} hardware={device.hardware_id} user={user.email}")

    # Set removal cooldown based on plan duration
    now = datetime.now(timezone.utc)
    cooldown_days = 30 if body.plan_duration_days <= 31 else 90
    user.device_removal_locked_until = now + timedelta(days=cooldown_days)

    # Mark support ticket as resolved if provided
    if body.ticket_id:
        from sqlalchemy import select as sa_select
        from ..models import IssueReport
        ticket_result = await db.execute(
            sa_select(IssueReport).where(IssueReport.ticket_id == body.ticket_id)
        )
        ticket = ticket_result.scalars().first()
        if ticket:
            ticket.resolved = True
            ticket.admin_notes = f"Device {device.hardware_id[:12]}... removed. Cooldown set for {cooldown_days} days."

    await db.delete(device)
    await db.commit()

    logger.info(
        f"admin_remove_device: removed device={device_id} hardware={device.hardware_id} "
        f"user={user.email} cooldown={cooldown_days}d ticket={body.ticket_id or 'none'}"
    )

    return {
        "success": True,
        "removed_hardware_id": device.hardware_id,
        "user_email": user.email,
        "cooldown_days": cooldown_days,
        "locked_until": user.device_removal_locked_until.isoformat(),
    }


# ── Device Removal Requests ──────────────────────────────────────────────────

@router.get("/device-removal-requests")
async def admin_list_device_removal_requests(
    status: str = Query("pending", pattern="^(pending|approved|rejected|all)$"),
    db: AsyncSession = Depends(get_db),
):
    """List device removal requests, optionally filtered by status."""
    q = select(DeviceRemovalRequest, User).join(User, DeviceRemovalRequest.user_id == User.id)
    if status != "all":
        q = q.where(DeviceRemovalRequest.status == status)
    q = q.order_by(DeviceRemovalRequest.created_at.desc())
    result = await db.execute(q)
    rows = result.all()
    return {
        "requests": [
            {
                "id": str(r.DeviceRemovalRequest.id),
                "device_id": str(r.DeviceRemovalRequest.device_id),
                "device_name": r.DeviceRemovalRequest.device_name,
                "hardware_id": r.DeviceRemovalRequest.hardware_id,
                "reason": r.DeviceRemovalRequest.reason,
                "status": r.DeviceRemovalRequest.status,
                "admin_note": r.DeviceRemovalRequest.admin_note or "",
                "created_at": r.DeviceRemovalRequest.created_at.isoformat() if r.DeviceRemovalRequest.created_at else None,
                "resolved_at": r.DeviceRemovalRequest.resolved_at.isoformat() if r.DeviceRemovalRequest.resolved_at else None,
                "user_email": r.User.email,
                "user_name": r.User.name,
            }
            for r in rows
        ]
    }


class ResolveRemovalRequest(BaseModel):
    action: str  # "approve" or "reject"
    admin_note: str = ""
    plan_duration_days: float = 365  # for cooldown calculation on approve


@router.post("/device-removal-requests/{request_id}/resolve")
async def admin_resolve_device_removal_request(
    request_id: str,
    body: ResolveRemovalRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    admin=Depends(require_admin),
):
    """Approve or reject a device removal request."""
    if body.action not in ("approve", "reject"):
        raise HTTPException(400, "action must be 'approve' or 'reject'")

    result = await db.execute(
        select(DeviceRemovalRequest).where(DeviceRemovalRequest.id == request_id)
    )
    req = result.scalar_one_or_none()
    if not req:
        raise HTTPException(404, "Request not found")
    if req.status != "pending":
        raise HTTPException(409, "Request already resolved")

    now = datetime.now(timezone.utc)
    req.status = "approved" if body.action == "approve" else "rejected"
    req.admin_note = body.admin_note
    req.resolved_at = now

    if body.action == "approve":
        # Remove the device and revoke its license (reuse existing logic)
        device_result = await db.execute(select(Device).where(Device.id == req.device_id))
        device = device_result.scalar_one_or_none()

        if device:
            user = await db.get(User, req.user_id)
            # Revoke active licenses for this device
            lic_result = await db.execute(
                select(License).where(
                    License.user_id == req.user_id,
                    License.hardware_id == device.hardware_id,
                    License.is_revoked == False,
                )
            )
            for lic in lic_result.scalars().all():
                lic.is_revoked = True

            # Set cooldown
            cooldown_days = 30 if body.plan_duration_days <= 31 else 90
            if user:
                user.device_removal_locked_until = now + timedelta(days=cooldown_days)

            await db.delete(device)

    await db.commit()

    await log_admin_action(
        db=db,
        action=f"device_removal_{body.action}",
        details=f"request={request_id} device={req.device_name} note={body.admin_note[:100]}",
        ip=request.client.host if request.client else "",
    )

    return {"success": True, "status": req.status}


# ── Manual Subscription ─────────────────────────────────────────────────────


class ManualSubscribeRequest(BaseModel):
    """Grant a subscription to a user. Search by email, user_id, or device hardware_id."""
    email: str = ""
    user_id: str = ""
    hardware_id: str = ""
    tier: str = "premium"
    duration_days: int = 365


@router.post("/subscribe")
async def manual_subscribe(body: ManualSubscribeRequest, db: AsyncSession = Depends(get_db)):
    """Admin manually subscribes a user/device."""
    now = datetime.now(timezone.utc)

    # Find user by email, user_id, or hardware_id
    user = None
    if body.user_id:
        user = await db.get(User, body.user_id)
    elif body.email:
        result = await db.execute(select(User).where(User.email == body.email.lower()))
        user = result.scalar_one_or_none()
    elif body.hardware_id:
        dev_result = await db.execute(select(Device).where(Device.hardware_id == body.hardware_id))
        device = dev_result.scalar_one_or_none()
        if device:
            user = await db.get(User, device.user_id)

    if not user:
        raise HTTPException(404, "User not found. Provide a valid email, user_id, or hardware_id.")

    # Get user's devices to issue licenses for
    dev_result = await db.execute(
        select(Device).where(Device.user_id == user.id)
    )
    devices = dev_result.scalars().all()

    if not devices:
        raise HTTPException(404, "User has no registered devices")

    # Target hardware_id: specific device if given, else the most recently seen
    if body.hardware_id:
        target_hw = body.hardware_id
    else:
        target_hw = sorted(devices, key=lambda d: d.last_seen or now, reverse=True)[0].hardware_id

    expires_at = now + timedelta(days=body.duration_days)

    # Revoke any existing license for this user+device
    existing_result = await db.execute(
        select(License).where(
            License.user_id == user.id,
            License.hardware_id == target_hw,
            License.is_revoked == False,
        )
    )
    for old_lic in existing_result.scalars().all():
        old_lic.is_revoked = True

    # Issue new license
    license_key = sign_license(str(user.id), target_hw, body.tier, expires_at)
    lic = License(
        user_id=user.id,
        license_key=license_key,
        tier=body.tier,
        expires_at=expires_at,
        hardware_id=target_hw,
    )
    db.add(lic)
    await db.commit()

    return {
        "ok": True,
        "user_email": user.email,
        "hardware_id": target_hw,
        "tier": body.tier,
        "expires_at": expires_at.isoformat(),
        "duration_days": body.duration_days,
    }


# ── Free Plan Configuration ─────────────────────────────────────────────────


class FreePlanConfigRequest(BaseModel):
    """Configure the free plan mode. Only one mode can be active at a time.
    - mode="months", months=6  → new signups get 6 months free
    - mode="until_date", until_date="2026-09-30"  → new signups are free until that date
    - mode="months", months=-1  → free forever
    """
    mode: str  # "months" or "until_date"
    months: int = 6
    until_date: str = ""  # ISO date like "2026-09-30"
    description: str = ""  # shown on the Free plan card in the app


@router.put("/free-plan")
async def configure_free_plan(body: FreePlanConfigRequest, request: Request = None, db: AsyncSession = Depends(get_db)):
    """Set the free plan mode. Enabling one disables the other."""
    if body.mode not in ("months", "until_date"):
        raise HTTPException(400, "mode must be 'months' or 'until_date'")

    # Update FREE_TRIAL_MODE
    mode_row = await db.get(Setting, "FREE_TRIAL_MODE")
    if mode_row:
        mode_row.value = body.mode
    else:
        db.add(Setting(key="FREE_TRIAL_MODE", value=body.mode))

    if body.mode == "months":
        # Set months, clear until_date
        months_row = await db.get(Setting, "FREE_TRIAL_MONTHS")
        if months_row:
            months_row.value = str(body.months)
        else:
            db.add(Setting(key="FREE_TRIAL_MONTHS", value=str(body.months)))

        date_row = await db.get(Setting, "FREE_TRIAL_UNTIL_DATE")
        if date_row:
            date_row.value = ""

    elif body.mode == "until_date":
        if not body.until_date:
            raise HTTPException(400, "until_date is required when mode is 'until_date'")
        # Validate date format
        try:
            datetime.fromisoformat(body.until_date)
        except ValueError:
            raise HTTPException(400, "until_date must be ISO format (e.g. 2026-09-30)")

        # Set until_date, clear months
        date_row = await db.get(Setting, "FREE_TRIAL_UNTIL_DATE")
        if date_row:
            date_row.value = body.until_date
        else:
            db.add(Setting(key="FREE_TRIAL_UNTIL_DATE", value=body.until_date))

        months_row = await db.get(Setting, "FREE_TRIAL_MONTHS")
        if months_row:
            months_row.value = "0"  # Disabled — until_date takes priority

    # Save free plan description
    desc_row = await db.get(Setting, "FREE_PLAN_DESCRIPTION")
    if desc_row:
        desc_row.value = body.description
    else:
        db.add(Setting(key="FREE_PLAN_DESCRIPTION", value=body.description))

    # Update existing free trial licenses — only extend, never shorten
    from datetime import timedelta
    now = datetime.now(timezone.utc)

    active_trials = await db.execute(
        select(License).where(
            License.tier == "free_trial",
            License.is_revoked == False,
            License.expires_at > now,
        )
    )
    updated_count = 0
    extended_licenses: list[License] = []

    if body.mode == "until_date":
        new_expiry = datetime.fromisoformat(body.until_date).replace(tzinfo=timezone.utc)
        for lic in active_trials.scalars().all():
            if new_expiry > lic.expires_at:
                lic.expires_at = new_expiry
                updated_count += 1
                extended_licenses.append(lic)

    elif body.mode == "months" and body.months > 0:
        for lic in active_trials.scalars().all():
            created = lic.issued_at.replace(tzinfo=timezone.utc) if lic.issued_at and lic.issued_at.tzinfo is None else (lic.issued_at or now)
            new_expiry = created + timedelta(days=body.months * 30)
            expires = lic.expires_at.replace(tzinfo=timezone.utc) if lic.expires_at and lic.expires_at.tzinfo is None else lic.expires_at
            if new_expiry > expires:
                lic.expires_at = new_expiry
                updated_count += 1
                extended_licenses.append(lic)

    elif body.mode == "months" and body.months == -1:
        forever = now + timedelta(days=365 * 100)
        for lic in active_trials.scalars().all():
            lic.expires_at = forever
            updated_count += 1
            extended_licenses.append(lic)

    # Delete any pending (unsent) free plan change notification — in case admin changed mind within 2 min
    pending = await db.execute(
        select(Notification).where(
            Notification.title.in_(["[Free Plan Update]", "Your free plan got extended!"]),
            Notification.send_after != None,
            Notification.send_after > now,
        )
    )
    for old_notif in pending.scalars().all():
        await db.delete(old_notif)

    # Send per-user notifications ONLY to users whose licenses were actually extended
    # Each notification uses the user's personality
    from ..personality import get_msg as p_msg

    for lic in extended_licenses:
        remaining_days = (lic.expires_at - now).days
        friendly_date = lic.expires_at.strftime('%B %d, %Y')

        # Look up user's personality
        user_row = await db.get(User, lic.user_id)
        p = user_row.personality if user_row and user_row.personality else 'friendly'

        if (body.mode == "months" and body.months == -1) or remaining_days > 365 * 10:
            title = p_msg(p, "extended_title")
            msg = p_msg(p, "extended_body_forever")
        else:
            remaining_months = remaining_days // 30
            if remaining_months > 0:
                time_str = f"{remaining_months} month{'s' if remaining_months != 1 else ''}"
            else:
                time_str = f"{remaining_days} day{'s' if remaining_days != 1 else ''}"
            title = p_msg(p, "extended_title")
            msg = p_msg(p, "extended_body", {"remaining": time_str, "date": friendly_date})

        db.add(Notification(
            title=title,
            message=msg,
            type="info",
            target="specific_user",
            target_user_id=lic.user_id,
            send_after=now + timedelta(minutes=2),
            expires_at=now + timedelta(days=30),
        ))

    # Single admin-visible summary (never delivered to users)
    if body.mode == "months" and body.months == -1:
        summary_msg = f"Set to unlimited (permanent free). {updated_count} license(s) extended."
    elif body.mode == "months":
        summary_msg = f"Set to {body.months} month(s). {updated_count} license(s) extended."
    else:
        summary_msg = f"Set to expire on {body.until_date}. {updated_count} license(s) extended."
    db.add(Notification(
        title="Free trial config updated",
        message=summary_msg,
        type="info",
        target="admin_only",
        expires_at=now + timedelta(days=7),
    ))

    await db.commit()

    if body.mode == "months":
        detail = f"Free trial set to {body.months} month(s), {updated_count} licenses extended"
    else:
        detail = f"Free trial set to until {body.until_date}, {updated_count} licenses extended"
    await log_admin_action(request, "free_plan_updated", detail, db)

    return {
        "ok": True,
        "mode": body.mode,
        "months": body.months if body.mode == "months" else None,
        "until_date": body.until_date if body.mode == "until_date" else None,
        "licenses_extended": updated_count,
        "notification_delayed": "2 minutes — change again to cancel",
    }


@router.get("/site-content")
async def get_all_site_content(db: AsyncSession = Depends(get_db)):
    """Get all editable site content for admin."""
    from ..models import SiteContent
    result = await db.execute(select(SiteContent).order_by(SiteContent.section, SiteContent.key))
    rows = result.scalars().all()
    sections: dict[str, dict[str, str]] = {}
    for r in rows:
        sec = r.section or "other"
        if sec not in sections:
            sections[sec] = {}
        sections[sec][r.key] = r.value
    return {"sections": sections, "all": {r.key: r.value for r in rows}}


@router.put("/site-content")
async def update_site_content(body: dict, request: Request = None, db: AsyncSession = Depends(get_db)):
    """Update site content. Body: { "key": "value", ... }"""
    from ..models import SiteContent
    updated = 0
    if len(body) > 50:
        raise HTTPException(400, "Too many keys (max 50)")
    changed_keys = []
    for key, value in body.items():
        if not isinstance(key, str) or not isinstance(value, str):
            continue
        if len(key) > 100 or len(value) > 5000:
            raise HTTPException(400, f"Key or value too long for: {key[:50]}")
        row = await db.get(SiteContent, key)
        if row:
            row.value = value
            updated += 1
            changed_keys.append(key)
        else:
            # Auto-detect section from key prefix
            section = key.split(".")[0] if "." in key else "other"
            db.add(SiteContent(key=key, value=value, section=section))
            updated += 1
            changed_keys.append(key)
    await db.commit()
    from ..main import invalidate_site_content_cache
    invalidate_site_content_cache()
    await log_admin_action(request, "site_content_updated", f"Updated {updated} keys: {', '.join(changed_keys[:10])}", db)
    return {"ok": True, "updated": updated}


@router.get("/alert-channels")
async def get_alert_channels():
    """Check which alert channels are configured."""
    from ..config import settings as cfg
    return {
        "discord_signups":       bool(cfg.DISCORD_WH_SIGNUPS),
        "discord_devices":       bool(cfg.DISCORD_WH_DEVICES),
        "discord_subscriptions": bool(cfg.DISCORD_WH_SUBSCRIPTIONS),
        "discord_alerts":        bool(cfg.DISCORD_WH_ALERTS),
        "discord_reports":       bool(cfg.DISCORD_WH_REPORTS),
        "discord_security":      bool(cfg.DISCORD_WH_SECURITY),
        "discord_activity":      bool(cfg.DISCORD_WH_ACTIVITY),
        "email_configured": bool(cfg.ADMIN_ALERT_EMAIL and cfg.RESEND_API_KEY),
    }


@router.get("/free-plan")
async def get_free_plan(db: AsyncSession = Depends(get_db)):
    """Get current free plan configuration."""
    mode_row = await db.get(Setting, "FREE_TRIAL_MODE")
    months_row = await db.get(Setting, "FREE_TRIAL_MONTHS")
    date_row = await db.get(Setting, "FREE_TRIAL_UNTIL_DATE")
    desc_row = await db.get(Setting, "FREE_PLAN_DESCRIPTION")

    mode = mode_row.value if mode_row else "months"
    months = int(months_row.value) if months_row and months_row.value else 4
    until_date = date_row.value if date_row else ""
    description = desc_row.value if desc_row else ""

    return {
        "mode": mode,
        "months": months,
        "months_active": mode == "months",
        "until_date": until_date,
        "until_date_active": mode == "until_date",
        "description": description,
    }


# ── Plans CRUD ───────────────────────────────────────────────────────────────


@router.get("/plans")
async def admin_get_plans(db: AsyncSession = Depends(get_db)):
    """List all plans (active and inactive)."""
    result = await db.execute(select(Plan).order_by(Plan.amount.desc()))
    plans = result.scalars().all()
    return {
        "plans": [
            {
                "id": p.id,
                "name": p.name,
                "amount": p.amount,
                "currency": p.currency,
                "description": p.description,
                "features": p.features or "",
                "duration_days": p.duration_days,
                "tier": p.tier,
                "is_active": p.is_active,
                "is_popular": p.is_popular,
                "created_at": p.created_at.isoformat() if p.created_at else None,
            }
            for p in plans
        ],
    }


class PlanCreateRequest(BaseModel):
    id: str              # e.g. "premium_quarterly"
    name: str            # "Premium - Quarterly"
    amount: int          # in paise (29900 = ₹299)
    currency: str = "INR"
    description: str = ""
    features: str = ""   # pipe-separated: "AI Transcription|Translation"
    duration_days: int
    tier: str = "premium"
    is_active: bool = True
    is_popular: bool = False


@router.post("/plans")
async def admin_create_plan(body: PlanCreateRequest, request: Request = None, db: AsyncSession = Depends(get_db)):
    """Create a new plan and notify all users."""
    existing = await db.get(Plan, body.id)
    if existing:
        raise HTTPException(409, f"Plan '{body.id}' already exists")
    plan = Plan(
        id=body.id,
        name=body.name,
        amount=body.amount,
        currency=body.currency,
        description=body.description,
        features=body.features,
        duration_days=body.duration_days,
        tier=body.tier,
        is_active=body.is_active,
        is_popular=body.is_popular,
    )
    db.add(plan)

    # Auto-notify users about new plan
    if body.is_active:
        price_str = f"₹{body.amount // 100}" if body.currency == "INR" else f"{body.amount // 100} {body.currency}"
        notif = Notification(
            title=f"New Plan Available: {body.name}",
            message=f"{body.name} is now available at {price_str} for {body.duration_days} days. Upgrade from your profile to get started.",
            type="promo",
            target="all",
        )
        db.add(notif)

    await db.commit()
    from ..main import invalidate_site_content_cache
    from ..geo import invalidate_plans_cache, purge_plans_cache_bg
    invalidate_site_content_cache()
    invalidate_plans_cache()
    purge_plans_cache_bg()
    price_str = f"₹{body.amount // 100}" if body.currency == "INR" else f"{body.amount // 100} {body.currency}"
    await log_admin_action(request, "plan_created", f"Plan '{body.id}' — {body.name} at {price_str} for {body.duration_days}d", db)
    return {"ok": True, "plan_id": plan.id}


class PlanUpdateRequest(BaseModel):
    name: str | None = None
    amount: int | None = None
    currency: str | None = None
    description: str | None = None
    features: str | None = None
    free_features: str | None = None
    free_trial_days: int | None = None
    duration_days: int | None = None
    tier: str | None = None
    is_active: bool | None = None
    is_popular: bool | None = None


@router.put("/plans/{plan_id}")
async def admin_update_plan(plan_id: str, body: PlanUpdateRequest, request: Request = None, db: AsyncSession = Depends(get_db)):
    """Update an existing plan's fields and notify users if price changed."""
    plan = await db.get(Plan, plan_id)
    if not plan:
        raise HTTPException(404, f"Plan '{plan_id}' not found")

    old_amount = plan.amount
    old_active = plan.is_active

    for field, value in body.model_dump(exclude_none=True).items():
        setattr(plan, field, value)

    # Notify users if price changed or plan reactivated
    price_changed = body.amount is not None and body.amount != old_amount
    reactivated = body.is_active is True and not old_active

    if price_changed or reactivated:
        currency = plan.currency or "INR"
        price_str = f"₹{plan.amount // 100}" if currency == "INR" else f"{plan.amount // 100} {currency}"
        if price_changed and plan.amount < old_amount:
            title = f"Price Drop: {plan.name}"
            message = f"{plan.name} is now {price_str} (was ₹{old_amount // 100}). Upgrade from your profile!"
            notif_type = "promo"
        elif reactivated:
            title = f"Plan Available Again: {plan.name}"
            message = f"{plan.name} is back at {price_str} for {plan.duration_days} days."
            notif_type = "update"
        else:
            title = f"Plan Updated: {plan.name}"
            message = f"{plan.name} pricing has been updated to {price_str}."
            notif_type = "info"

        notif = Notification(
            title=title,
            message=message,
            type=notif_type,
            target="all",
        )
        db.add(notif)

    await db.commit()
    from ..main import invalidate_site_content_cache
    from ..geo import invalidate_plans_cache, purge_plans_cache_bg
    invalidate_site_content_cache()
    invalidate_plans_cache()
    purge_plans_cache_bg()
    changed = ', '.join(f'{k}={v}' for k, v in body.model_dump(exclude_none=True).items())
    await log_admin_action(request, "plan_updated", f"Plan '{plan_id}': {changed}", db)
    return {"ok": True, "plan_id": plan.id}


@router.delete("/plans/{plan_id}")
async def admin_delete_plan(plan_id: str, request: Request = None, db: AsyncSession = Depends(get_db)):
    """Deactivate a plan (soft delete — keeps history intact)."""
    plan = await db.get(Plan, plan_id)
    if not plan:
        raise HTTPException(404, f"Plan '{plan_id}' not found")
    plan.is_active = False
    await db.commit()
    from ..main import invalidate_site_content_cache
    from ..geo import invalidate_plans_cache, purge_plans_cache_bg
    invalidate_site_content_cache()
    invalidate_plans_cache()
    purge_plans_cache_bg()
    await log_admin_action(request, "plan_deleted", f"Plan '{plan_id}' ({plan.name}) deactivated", db)
    return {"ok": True, "deactivated": plan_id}


# ── User & Device Management ────────────────────────────────────────────────


@router.put("/users/{user_id}/block")
async def block_user(user_id: str, request: Request = None, db: AsyncSession = Depends(get_db)):
    """Block a user — prevents login on all devices."""
    user = await db.get(User, user_id)
    if not user:
        raise HTTPException(404, "User not found")
    user.is_blocked = True
    await db.commit()
    await log_admin_action(request, "user_blocked", f"User {user.email} blocked", db)
    return {"ok": True, "user_email": user.email, "blocked": True}


@router.put("/users/{user_id}/unblock")
async def unblock_user(user_id: str, request: Request = None, db: AsyncSession = Depends(get_db)):
    """Unblock a user."""
    user = await db.get(User, user_id)
    if not user:
        raise HTTPException(404, "User not found")
    user.is_blocked = False
    await db.commit()
    await log_admin_action(request, "user_unblocked", f"User {user.email} unblocked", db)
    return {"ok": True, "user_email": user.email, "blocked": False}


@router.put("/devices/{device_id}/block")
async def block_device(device_id: str, request: Request = None, db: AsyncSession = Depends(get_db)):
    """Block a specific device — prevents login on this device only."""
    device = await db.get(Device, device_id)
    if not device:
        raise HTTPException(404, "Device not found")
    device.is_blocked = True
    await db.commit()
    await log_admin_action(request, "device_blocked", f"Device {device.hardware_id[:16]}… blocked", db)
    return {"ok": True, "hardware_id": device.hardware_id, "blocked": True}


@router.put("/devices/{device_id}/unblock")
async def unblock_device(device_id: str, request: Request = None, db: AsyncSession = Depends(get_db)):
    """Unblock a device."""
    device = await db.get(Device, device_id)
    if not device:
        raise HTTPException(404, "Device not found")
    device.is_blocked = False
    await db.commit()
    await log_admin_action(request, "device_unblocked", f"Device {device.hardware_id[:16]}… unblocked", db)
    return {"ok": True, "hardware_id": device.hardware_id, "blocked": False}


@router.put("/users/{user_id}/revoke-subscription")
async def revoke_subscription(user_id: str, request: Request = None, db: AsyncSession = Depends(get_db)):
    """Revoke ALL active licenses for a user across all devices."""
    user = await db.get(User, user_id)
    if not user:
        raise HTTPException(404, "User not found")
    result = await db.execute(
        select(License).where(License.user_id == user.id, License.is_revoked == False)
    )
    revoked = 0
    for lic in result.scalars().all():
        lic.is_revoked = True
        revoked += 1
    await db.commit()
    await log_admin_action(request, "subscription_revoked", f"Revoked {revoked} license(s) for {user.email}", db)
    return {"ok": True, "user_email": user.email, "licenses_revoked": revoked}


@router.put("/users/{user_id}/reset-to-free")
async def reset_to_free(user_id: str, request: Request = None, db: AsyncSession = Depends(get_db)):
    """Revoke all paid licenses and issue a fresh free trial for this user."""
    from ..deps import get_free_trial_months, get_setting

    user = await db.get(User, user_id)
    if not user:
        raise HTTPException(404, "User not found")

    # Revoke all existing licenses
    result = await db.execute(
        select(License).where(License.user_id == user.id, License.is_revoked == False)
    )
    for lic in result.scalars().all():
        lic.is_revoked = True

    # Get the user's most recent device
    dev_result = await db.execute(
        select(Device).where(Device.user_id == user.id).order_by(Device.last_seen.desc())
    )
    device = dev_result.scalar_one_or_none()
    hw_id = device.hardware_id if device else ""

    # Issue new free trial
    now = datetime.now(timezone.utc)
    trial_mode = await get_setting(db, "FREE_TRIAL_MODE", "months")
    if trial_mode == "until_date":
        until_str = await get_setting(db, "FREE_TRIAL_UNTIL_DATE", "")
        if until_str:
            try:
                expires_at = datetime.fromisoformat(until_str).replace(tzinfo=timezone.utc)
                if expires_at <= now:
                    expires_at = now + timedelta(days=30)
            except ValueError:
                expires_at = now + timedelta(days=30)
        else:
            expires_at = now + timedelta(days=30)
    else:
        free_months = await get_free_trial_months(db)
        if free_months == -1:
            expires_at = now + timedelta(days=365 * 100)
        else:
            expires_at = now + timedelta(days=max(free_months, 1) * 30)

    license_key = sign_license(str(user.id), hw_id, "free_trial", expires_at)
    new_lic = License(
        user_id=user.id,
        license_key=license_key,
        tier="free_trial",
        expires_at=expires_at,
        hardware_id=hw_id,
    )
    db.add(new_lic)
    await db.commit()
    await log_admin_action(request, "user_reset_to_free", f"User {user.email} reset to free trial (expires {expires_at.strftime('%Y-%m-%d')})", db)

    return {
        "ok": True,
        "user_email": user.email,
        "new_tier": "free_trial",
        "expires_at": expires_at.isoformat(),
    }


@router.get("/plans-cache")
async def get_plans_cache_admin(_=Depends(require_admin)):
    """Return the current in-memory geo plans cache for admin inspection."""
    from ..geo import get_plans_cache
    cache = get_plans_cache()
    return {"cache": cache, "built": cache is not None, "countries": len(cache) if cache else 0}


@router.post("/refresh-plans-cache")
async def refresh_plans_cache(request: Request, db: AsyncSession = Depends(get_db), _=Depends(require_admin)):
    """Rebuild the geo pricing cache from DB (India) + geo table. Call after updating plans in DB or Paddle."""
    from sqlalchemy import select as sa_select
    from ..models import Plan, Setting
    from ..geo import build_plans_cache, get_plans_cache
    from datetime import date as _date

    plans_result = await db.execute(
        sa_select(Plan).where(Plan.is_active == True).order_by(Plan.duration_days)
    )
    db_plans = plans_result.scalars().all()

    settings_rows = (await db.execute(sa_select(Setting).where(Setting.key.in_([
        "PAYMENT_MODE", "FREE_TRIAL_ENABLED", "FREE_TRIAL_MODE",
        "FREE_TRIAL_MONTHS", "FREE_TRIAL_UNTIL_DATE",
    ])))).scalars().all()
    settings_map = {s.key: s.value for s in settings_rows}

    monthly_plan = next((p for p in db_plans if p.duration_days < 365), None)
    yearly_plan = next((p for p in db_plans if p.duration_days >= 365), None)

    india_monthly = monthly_plan.amount if monthly_plan else 14900
    india_yearly = yearly_plan.amount if yearly_plan else 99900
    india_features = yearly_plan.features if yearly_plan else ""
    monthly_name = monthly_plan.name if monthly_plan else "Premium - Monthly"
    yearly_name = yearly_plan.name if yearly_plan else "Premium - Yearly"
    free_features = yearly_plan.free_features if yearly_plan else ""

    payment_mode = settings_map.get("PAYMENT_MODE", "paid")
    trial_enabled = settings_map.get("FREE_TRIAL_ENABLED", "false").lower() == "true"
    trial_mode = settings_map.get("FREE_TRIAL_MODE", "months")
    trial_months = int(settings_map.get("FREE_TRIAL_MONTHS", "1") or "1")
    trial_until_date = settings_map.get("FREE_TRIAL_UNTIL_DATE", "")

    if payment_mode == "free":
        trial_days = -1
    elif trial_enabled:
        if trial_mode == "months":
            trial_days = trial_months * 30
        elif trial_mode == "until_date" and trial_until_date:
            try:
                trial_days = max((_date.fromisoformat(trial_until_date) - _date.today()).days, 0)
            except ValueError:
                trial_days = 0
        else:
            trial_days = 0
    else:
        trial_days = 0

    cache = await build_plans_cache(india_monthly, india_yearly, india_features, monthly_name, yearly_name, trial_days, free_features, payment_mode)
    await log_admin_action(request, "refresh_plans_cache", f"Plans cache refreshed — {len(cache)} countries", db)

    return {"ok": True, "countries": len(cache), "india_monthly": india_monthly, "india_yearly": india_yearly}
