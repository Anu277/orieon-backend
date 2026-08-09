"""Telemetry routes: ping (app_start), benchmark submit."""

import logging
import re
from datetime import datetime, timedelta, timezone

logger = logging.getLogger("orieon.telemetry")

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, field_validator
from sqlalchemy import select
from sqlalchemy import delete as sql_delete
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.dialects.postgresql import insert as pg_insert

from ..config import settings as app_settings
from ..database import get_db, async_session
from ..deps import get_current_user
from ..models import BenchmarkResult, Notification, NotificationRead, Telemetry, User
from ..rate_limit_helper import require_rate_limit

router = APIRouter(prefix="/api/telemetry", tags=["telemetry"])

# Regex for device/hardware IDs — alphanumeric + hyphens, 8-128 chars
DEVICE_ID_RE = re.compile(r'^[a-zA-Z0-9\-]{8,128}$')


# ── Schemas ──────────────────────────────────────────────────────────────────


class SystemInfo(BaseModel):
    cpu_model: str = ""
    gpu_name: str = ""
    gpu_vram_mb: int = 0
    ram_mb: int = 0
    os: str = ""


class PingRequest(BaseModel):
    user_id: str = ""
    hardware_id: str = ""
    event: str = "app_start"
    timestamp: str = ""
    app_version: str = ""
    system: SystemInfo = SystemInfo()

    @field_validator('hardware_id')
    @classmethod
    def validate_hardware_id(cls, v: str) -> str:
        if v and not DEVICE_ID_RE.match(v):
            raise ValueError('Invalid hardware_id format')
        return v

    @field_validator('user_id')
    @classmethod
    def validate_user_id(cls, v: str) -> str:
        if v and len(v) > 128:
            raise ValueError('user_id too long')
        return v

    @field_validator('event')
    @classmethod
    def validate_event(cls, v: str) -> str:
        allowed_events = {'app_start', 'app_close', 'heartbeat', 'error'}
        if v and v not in allowed_events:
            raise ValueError(f'Invalid event type: {v}')
        return v


class BenchmarkResults(BaseModel):
    cpu_model: str = ""
    gpu_name: str = ""
    gpu_vram_mb: int = 0
    ram_mb: int = 0
    device_manufacturer: str = ""
    device_model: str = ""
    whisper_small_rtf: float | None = None          # best small RTF (gpu, else cpu) — upsert comparison key
    whisper_small_cpu_rtf: float | None = None
    whisper_small_gpu_rtf: float | None = None
    whisper_large_cpu_rtf: float | None = None
    whisper_large_gpu_rtf: float | None = None
    whisper_medium_rtf: float | None = None         # legacy/unused by current bench, kept for back-compat
    llm_tokens_per_sec: float | None = None
    translate_sentences_per_sec: float | None = None


class BenchmarkRequest(BaseModel):
    user_id: str = ""
    hardware_id: str = ""
    results: BenchmarkResults

    @field_validator('hardware_id')
    @classmethod
    def validate_hardware_id(cls, v: str) -> str:
        if v and not DEVICE_ID_RE.match(v):
            raise ValueError('Invalid hardware_id format')
        return v


# ── Routes ───────────────────────────────────────────────────────────────────


@router.post("/ping")
async def ping(body: PingRequest, request: Request):
    now = datetime.now(timezone.utc)

    ping_key = body.hardware_id or (request.client.host if request.client else "unknown")
    await require_rate_limit(f"telemetry-ping:{ping_key}", 30, 60, "Too many requests. Please wait {retry_after} seconds.")

    # Parse client timestamp
    client_date = None
    if body.timestamp:
        try:
            client_date = datetime.fromisoformat(body.timestamp.replace("Z", "+00:00"))
        except ValueError:
            pass

    # Geo lookup on every app_start ping (not just signup) — done BEFORE opening
    # a DB session (no `Depends(get_db)` on this route anymore). This is the
    # highest-traffic endpoint in the backend (fires on every desktop app
    # launch), and geolocate_ip is an external HTTP call that can take a few
    # seconds; holding a pooled DB connection open for the whole call caused
    # QueuePool exhaustion for unrelated requests under load (same root cause
    # as the /api/visit fix in public_routes/stats.py).
    ip = request.client.host if request.client else ""
    geo = {}
    if body.event == "app_start" and ip:
        from ..geo import geolocate_ip
        try:
            geo = await geolocate_ip(ip)
        except Exception:  # nosec B110
            pass

    async with async_session() as db:
        # Verify user exists before linking telemetry (prevents FK violation on stale user_id)
        resolved_user_id = None
        if body.user_id:
            exists = await db.get(User, body.user_id)
            if exists:
                resolved_user_id = body.user_id

        # Record telemetry event with geo data
        event = Telemetry(
            user_id=resolved_user_id,
            hardware_id=body.hardware_id,
            event_type=body.event,
            payload={
                "app_version": body.app_version,
                "system": body.system.model_dump(),
                "geo": geo if geo else None,
            },
            client_date=client_date,
            ip_address=ip,
        )
        db.add(event)

        # Update user geo on every app_start (keeps location fresh)
        if body.event == "app_start" and body.user_id and geo:
            user_for_geo = await db.get(User, body.user_id)
            if user_for_geo:
                if geo.get("country_code"):
                    user_for_geo.geo_country = geo["country_code"]
                if geo.get("city"):
                    user_for_geo.geo_city = geo["city"]

        # Update last_login — only if the request includes a valid session token
        # This prevents arbitrary user_id from updating other users' timestamps
        if body.user_id:
            auth_header = request.headers.get("authorization", "")
            if auth_header.startswith("Bearer "):
                from ..license_utils import verify_session_token
                claims = verify_session_token(auth_header[7:])
                if claims and claims.get("sub") == body.user_id:
                    user = await db.get(User, body.user_id)
                    if user:
                        user.last_login = now
                        if user.first_login is None:
                            user.first_login = now

        await db.commit()

        # Fetch pending notifications for this user
        notifications = []
        notif_query = select(Notification).where(
            Notification.target.in_(["all"]),
        )
        if body.user_id:
            # Also include user-specific notifications
            notif_query = select(Notification).where(
                (Notification.target == "all")
                | (
                    (Notification.target == "specific_user")
                    & (Notification.target_user_id == body.user_id)
                )
            )

        # Only non-expired and past send_after delay
        notif_query = notif_query.where(
            (Notification.expires_at == None) | (Notification.expires_at > now)
        ).where(
            (Notification.send_after == None) | (Notification.send_after <= now)
        )

        result = await db.execute(notif_query.order_by(Notification.created_at.desc()).limit(20))
        all_notifs = result.scalars().all()

        # Get read status for this device
        read_ids: set[str] = set()
        if body.hardware_id and all_notifs:
            notif_ids = [n.id for n in all_notifs]
            read_result = await db.execute(
                select(NotificationRead.notification_id).where(
                    NotificationRead.device_id == body.hardware_id,
                    NotificationRead.notification_id.in_(notif_ids),
                )
            )
            read_ids = {str(r) for r in read_result.scalars().all()}

        for n in all_notifs:
            notifications.append({
                "id": str(n.id),
                "title": n.title,
                "message": n.message,
                "type": n.type,
                "created_at": n.created_at.isoformat() if n.created_at else "",
                "read": str(n.id) in read_ids,
            })

        # Cleanup: delete read notifications older than 30 days for this device
        if body.hardware_id:
            cutoff_30d = now - timedelta(days=30)
            await db.execute(
                sql_delete(NotificationRead).where(
                    NotificationRead.device_id == body.hardware_id,
                    NotificationRead.read_at < cutoff_30d,
                )
            )

        await db.commit()

    return {
        "ok": True,
        "notifications": notifications,
        "server_message": None,
    }


class MarkReadRequest(BaseModel):
    hardware_id: str
    notification_ids: list[str]

    @field_validator('hardware_id')
    @classmethod
    def validate_hardware_id(cls, v: str) -> str:
        if not v or not DEVICE_ID_RE.match(v):
            raise ValueError('Invalid hardware_id format')
        return v

    @field_validator('notification_ids')
    @classmethod
    def validate_notification_ids(cls, v: list[str]) -> list[str]:
        if len(v) > 50:
            raise ValueError('Too many notification IDs (max 50)')
        import uuid
        for nid in v:
            try:
                uuid.UUID(nid)
            except (ValueError, AttributeError):
                raise ValueError(f'Invalid notification ID format: {nid[:50]}')
        return v


@router.post("/notifications/mark-read")
async def mark_notifications_read(body: MarkReadRequest, request: Request, db: AsyncSession = Depends(get_db)):
    """Mark notifications as read for a specific device. Requires valid session token."""
    if not body.hardware_id or not body.notification_ids:
        return {"ok": True, "marked": 0}

    # Require a valid session token — no unauthenticated access
    auth_header = request.headers.get("authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(401, "Authentication required")
    from ..license_utils import verify_session_token
    claims = verify_session_token(auth_header[7:])
    if not claims:
        raise HTTPException(401, "Invalid session token")

    marked = 0
    for nid in body.notification_ids:
        # Check if already read
        existing = await db.execute(
            select(NotificationRead).where(
                NotificationRead.notification_id == nid,
                NotificationRead.device_id == body.hardware_id,
            )
        )
        if not existing.scalar_one_or_none():
            db.add(NotificationRead(notification_id=nid, device_id=body.hardware_id))
            marked += 1

    if marked > 0:
        await db.commit()
    return {"ok": True, "marked": marked}


class TamperAlertRequest(BaseModel):
    hardware_id: str = ""
    user_id: str = ""
    reason: str = ""
    timestamp: str = ""

    @field_validator('hardware_id')
    @classmethod
    def validate_hardware_id(cls, v: str) -> str:
        if v and not DEVICE_ID_RE.match(v):
            raise ValueError('Invalid hardware_id format')
        return v

    @field_validator('user_id')
    @classmethod
    def validate_user_id(cls, v: str) -> str:
        if v and len(v) > 128:
            raise ValueError('user_id too long')
        return v

    @field_validator('reason')
    @classmethod
    def validate_reason(cls, v: str) -> str:
        if len(v) > 500:
            raise ValueError('reason too long (max 500)')
        return v


@router.post("/tamper-alert")
async def receive_tamper_alert(body: TamperAlertRequest, request: Request, db: AsyncSession = Depends(get_db)):
    """Receive client-side tamper detection alerts. Logged as critical security alerts."""
    if not app_settings.ENABLE_TELEMETRY:
        return {"status": "ok"}
    ip = request.client.host if request.client else ""

    # Rate limit: max 10 tamper alerts per IP per 5 minutes to prevent alert flooding
    ip_key = f"tamper-ip:{ip}"
    await require_rate_limit(ip_key, 10, 300, "Too many tamper alerts. Retry after {retry_after}s.")

    from ..security import log_security_alert
    import asyncio
    asyncio.create_task(log_security_alert(
        alert_type="client_tamper",
        severity="critical",
        source_ip=ip,
        endpoint="/api/telemetry/tamper-alert",
        details=f"reason={body.reason} user={body.user_id} hwid={body.hardware_id} client_time={body.timestamp}",
        device_id=body.hardware_id,
    ))
    return {"ok": True}


@router.post("/benchmark")
async def submit_benchmark(
    body: BenchmarkRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not app_settings.ENABLE_TELEMETRY:
        return {"status": "ok"}

    # Rate limit: max 3 benchmark submissions per device per 24 hours
    rl_key = f"bench:{body.hardware_id}"
    await require_rate_limit(rl_key, 3, 86400, "Benchmark already recorded today. Retry after {retry_after}s.")

    # Comparison key = best small RTF. Prefer the explicit field; else derive from gpu/cpu
    # so older/newer clients that only send the per-device RTFs still populate it.
    new_rtf = body.results.whisper_small_rtf
    if new_rtf is None:
        candidates = [r for r in (body.results.whisper_small_gpu_rtf,
                                  body.results.whisper_small_cpu_rtf) if r is not None]
        new_rtf = min(candidates) if candidates else None

    # All store-only fields collapse into one JSON blob (never queried/filtered individually)
    results_json = {
        "cpu_model": body.results.cpu_model,
        "gpu_name": body.results.gpu_name,
        "gpu_vram_mb": body.results.gpu_vram_mb,
        "ram_mb": body.results.ram_mb,
        "device_manufacturer": body.results.device_manufacturer,
        "device_model": body.results.device_model,
        "whisper_small_cpu_rtf": body.results.whisper_small_cpu_rtf,
        "whisper_small_gpu_rtf": body.results.whisper_small_gpu_rtf,
        "whisper_large_cpu_rtf": body.results.whisper_large_cpu_rtf,
        "whisper_large_gpu_rtf": body.results.whisper_large_gpu_rtf,
        "whisper_medium_rtf": body.results.whisper_medium_rtf,
        "llm_tokens_per_sec": body.results.llm_tokens_per_sec,
        "translate_sentences_per_sec": body.results.translate_sentences_per_sec,
    }

    # Atomic upsert: INSERT ... ON CONFLICT (hardware_id) DO UPDATE only if new RTF is better.
    # The WHERE clause on DO UPDATE means if existing RTF is already lower, nothing is written —
    # no race condition possible since the DB handles it in a single statement.
    stmt = (
        pg_insert(BenchmarkResult)
        .values(
            user_id=body.user_id or None,
            hardware_id=body.hardware_id,
            whisper_small_rtf=new_rtf,
            results=results_json,
        )
        .on_conflict_do_update(
            index_elements=["hardware_id"],
            set_=dict(
                user_id=body.user_id or None,
                whisper_small_rtf=new_rtf,
                results=results_json,
                benchmark_date=datetime.now(timezone.utc),
            ),
            # Only overwrite if the new result is strictly better (lower RTF)
            where=(
                (BenchmarkResult.whisper_small_rtf == None) |  # noqa: E711
                (new_rtf != None and BenchmarkResult.whisper_small_rtf > new_rtf)  # noqa: E711
            ) if new_rtf is not None else (BenchmarkResult.whisper_small_rtf == None),  # noqa: E711
        )
    )
    await db.execute(stmt)
    await db.commit()
    return {"ok": True}
