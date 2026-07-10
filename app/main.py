"""Orieon Backend -FastAPI application."""

import warnings
warnings.filterwarnings("ignore", category=UserWarning, module="sklearn")

import logging
import os
import time
import traceback
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy import Integer as sa_Integer
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .database import Base, engine
from .models import AdminUser, Plan, Setting
from .config import settings as app_settings
from .routes import admin, auth, feedback, issues, license, payment, telemetry, updates
from .security import AdminAuditMiddleware, RateLimitMiddleware, SecurityHeadersMiddleware

# ── Structured logging ──────────────────────────────────────────────────────
import os as _os
from logging.handlers import RotatingFileHandler as _RFH

_fmt = logging.Formatter("%(asctime)s | %(levelname)-8s | %(name)s | %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
_sh = logging.StreamHandler()
_sh.setFormatter(_fmt)

# File logging only when not on Cloud Run (local dev)
_handlers: list = [_sh]
if not _os.getenv("K_SERVICE"):  # K_SERVICE is set by Cloud Run
    _log_dir = _os.path.join(_os.path.dirname(__file__), "..", "logs")
    _os.makedirs(_log_dir, exist_ok=True)
    _log_file = _os.path.join(_log_dir, "backend.log")
    _fh = _RFH(_log_file, maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8")
    _fh.setFormatter(_fmt)
    _handlers.append(_fh)

logging.basicConfig(level=getattr(logging, app_settings.LOG_LEVEL.upper(), logging.INFO), handlers=_handlers)
logger = logging.getLogger("orieon")

# Suppress noisy DNS-resolution tracebacks from httpx's thread pool on Windows.
# These are transient getaddrinfo failures; our retry logic handles them silently.
import threading as _threading
import socket as _socket

def _thread_exc_hook(args: _threading.ExceptHookArgs) -> None:
    if isinstance(args.exc_value, OSError) and "getaddrinfo" in str(args.exc_value):
        return  # swallow — retry in discord._send handles it
    # re-raise everything else through the normal logging path
    logger.error(
        "Unhandled exception in thread %s",
        args.thread.name if args.thread else "unknown",
        exc_info=(args.exc_type, args.exc_value, args.exc_tb),
    )

_threading.excepthook = _thread_exc_hook


def _ensure_rsa_keys():
    """Validate RSA keys are set in environment variables. Raises on startup if missing."""
    if not app_settings.RSA_PRIVATE_KEY or not app_settings.RSA_PUBLIC_KEY:
        raise RuntimeError(
            "FATAL: RSA_PRIVATE_KEY and RSA_PUBLIC_KEY must be set in .env.\n"
            "Generate once with:\n"
            "  python -c \"from cryptography.hazmat.primitives.asymmetric import rsa; "
            "from cryptography.hazmat.primitives import serialization; "
            "k=rsa.generate_private_key(65537,2048); "
            "print(k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.TraditionalOpenSSL,serialization.NoEncryption()).decode()); "
            "print(k.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode())\"\n"
            "Then paste the PEM values into .env (replace newlines with \\n)."
        )
    logger.info("RSA keys loaded from environment variables.")


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Ensure RSA keys exist before anything else
    _ensure_rsa_keys()

    # Validate production secrets before anything else
    app_settings.validate_production()

    # Validate CORS origins are not empty
    origins = [o.strip() for o in app_settings.CORS_ORIGINS.split(",") if o.strip()]
    if not origins:
        raise RuntimeError("FATAL: CORS_ORIGINS is empty — no origins will be allowed. Set at least one origin in .env")
    logger.info(f"CORS origins: {origins}")
    logger.info(f"Environment: {app_settings.DEPLOYMENT_ENV}")

    # Connect to DB — retry up to 5x to handle Neon cold starts
    import asyncio as _asyncio
    for attempt in range(1, 6):
        try:
            await engine.dispose()
            async with engine.begin() as conn:
                await conn.execute(text("DEALLOCATE ALL"))
                await conn.run_sync(Base.metadata.create_all)
                # Safe column additions (idempotent — ignored if column already exists)
                for stmt in [
                    "ALTER TABLE plans ADD COLUMN IF NOT EXISTS free_trial_days INTEGER NOT NULL DEFAULT 7",
                    "ALTER TABLE plans ADD COLUMN IF NOT EXISTS free_features TEXT NOT NULL DEFAULT ''",
                    # Remove duplicates (keep best RTF per device) before adding unique constraint
                    """DELETE FROM benchmark_results WHERE id NOT IN (
                        SELECT DISTINCT ON (hardware_id) id FROM benchmark_results
                        ORDER BY hardware_id, whisper_small_rtf ASC NULLS LAST
                    )""",
                    # One row per device enforced at DB level — idempotent
                    "CREATE UNIQUE INDEX IF NOT EXISTS uq_benchmark_hardware_id ON benchmark_results (hardware_id)",
                    # ── Collapse store-only benchmark columns into a single JSONB `results` blob ──
                    # (cpu/gpu/ram/device/other RTFs are never filtered — only whisper_small_rtf stays a column)
                    "ALTER TABLE benchmark_results ADD COLUMN IF NOT EXISTS results JSONB",
                    # Backfill + drop wrapped in a DO block with dynamic SQL so the column references
                    # are only evaluated WHEN the old columns still exist (idempotent across restarts).
                    """DO $$
                    BEGIN
                        IF EXISTS (
                            SELECT 1 FROM information_schema.columns
                            WHERE table_name='benchmark_results' AND column_name='cpu_model'
                        ) THEN
                            EXECUTE $sql$
                                UPDATE benchmark_results SET results = jsonb_build_object(
                                    'cpu_model', COALESCE(cpu_model, ''),
                                    'gpu_name', COALESCE(gpu_name, ''),
                                    'gpu_vram_mb', COALESCE(gpu_vram_mb, 0),
                                    'ram_mb', COALESCE(ram_mb, 0),
                                    'device_manufacturer', COALESCE(device_manufacturer, ''),
                                    'device_model', COALESCE(device_model, ''),
                                    'whisper_medium_rtf', whisper_medium_rtf,
                                    'llm_tokens_per_sec', llm_tokens_per_sec,
                                    'translate_sentences_per_sec', translate_sentences_per_sec
                                ) WHERE results IS NULL
                            $sql$;
                            ALTER TABLE benchmark_results
                                DROP COLUMN IF EXISTS cpu_model,
                                DROP COLUMN IF EXISTS gpu_name,
                                DROP COLUMN IF EXISTS gpu_vram_mb,
                                DROP COLUMN IF EXISTS ram_mb,
                                DROP COLUMN IF EXISTS device_manufacturer,
                                DROP COLUMN IF EXISTS device_model,
                                DROP COLUMN IF EXISTS whisper_medium_rtf,
                                DROP COLUMN IF EXISTS llm_tokens_per_sec,
                                DROP COLUMN IF EXISTS translate_sentences_per_sec;
                        END IF;
                    END $$;""",
                ]:
                    await conn.execute(text(stmt))
                # Backfill features on existing plans if blank
                _yearly_features = "AI Transcription (100+ languages)|AI Translation (21 languages)|Orin AI Search & Chat|Video Summarization|GPU-accelerated processing|Performance benchmark|Priority support"
                _free_features = "Import any video format|Playlist management|Full video playback|Subtitle display & styling"
                await conn.execute(text(
                    "UPDATE plans SET features = :f WHERE id = 'premium_yearly' AND (features IS NULL OR features = '')"
                ), {"f": _yearly_features})
                await conn.execute(text(
                    "UPDATE plans SET features = :f WHERE id = 'premium_monthly' AND (features IS NULL OR features = '')"
                ), {"f": _yearly_features})
                await conn.execute(text(
                    "UPDATE plans SET free_features = :f WHERE (free_features IS NULL OR free_features = '')"
                ), {"f": _free_features})
            logger.info("Database connected and tables verified.")
            break
        except Exception as e:
            if attempt < 5:
                logger.warning(f"DB connect attempt {attempt}/5 failed ({type(e).__name__}), retrying in {attempt * 2}s...")
                await _asyncio.sleep(attempt * 2)
            else:
                logger.critical(
                    f"FATAL: Cannot connect to database after 5 attempts.\n"
                    f"  Error: {type(e).__name__}: {e}\n"
                    f"  Check DATABASE_URL in .env.\n"
                    f"  Current URL (masked): {str(app_settings.DATABASE_URL)[:40]}..."
                )
                raise

    # Seed default settings if not present
    from .database import async_session
    async with async_session() as db:
        for key, val in [
            ("FREE_TRIAL_MONTHS", str(app_settings.DEFAULT_FREE_TRIAL_MONTHS)),
            ("FREE_TRIAL_MODE", "months"),          # "months" or "until_date"
            ("FREE_TRIAL_UNTIL_DATE", ""),           # ISO date like "2026-09-30" (only used when mode=until_date)
            ("MAX_DEVICES_PER_USER", str(app_settings.DEFAULT_MAX_DEVICES)),
            ("LICENSE_PREMIUM_DAYS", str(app_settings.DEFAULT_PREMIUM_DAYS)),
            ("PAYMENT_MODE", "free"),               # "free" = beta/everyone premium, "paid" = payments required
            ("FREE_TRIAL_ENABLED", "true"),         # "true" = trial offered when PAYMENT_MODE=paid, "false" = direct paid only
        ]:
            existing = await db.get(Setting, key)
            if existing is None:
                db.add(Setting(key=key, value=val))
        # Seed default plans if not present
        default_plans = [
            {"id": "premium_yearly", "name": "Premium - Yearly", "amount": 99900, "currency": "INR",
             "description": "Orieon Premium - 1 Year", "duration_days": 365, "tier": "premium", "is_popular": True},
            {"id": "premium_monthly", "name": "Premium - Monthly", "amount": 14900, "currency": "INR",
             "description": "Orieon Premium - 1 Month", "duration_days": 30, "tier": "premium", "is_popular": False},
        ]
        for p in default_plans:
            existing = await db.get(Plan, p["id"])
            if existing is None:
                db.add(Plan(**p))

        # Seed default admin user if none exists
        from sqlalchemy import select, func
        admin_count = (await db.execute(select(func.count()).select_from(AdminUser))).scalar()
        if admin_count == 0:
            from .auth_utils import hash_password
            db.add(AdminUser(
                username=app_settings.ADMIN_DEFAULT_USERNAME,
                password_hash=hash_password(app_settings.ADMIN_DEFAULT_PASSWORD),
            ))

        # Seed default site content if empty
        from .models import SiteContent
        # Clean up old pricing plan content (now managed by Plans page)
        from sqlalchemy import delete as sa_delete
        await db.execute(
            sa_delete(SiteContent).where(
                SiteContent.key.like("pricing.free.%") | SiteContent.key.like("pricing.pro.%")
            )
        )

        content_count = (await db.execute(select(func.count()).select_from(SiteContent))).scalar()
        if content_count == 0:
            defaults = [
                ("hero.badge", "V3.0 Intelligence", "hero"),
                ("hero.subtitle", "The world's first AI-native video player that indexes every word, visual, and moment. Search your local library like a private neural network.", "hero"),
                ("pricing.title", "Two plans. Both free.", "pricing"),
                ("pricing.subtitle", "Every feature is completely free right now. No credit card, no time limit, no catch.", "pricing"),
                ("pricing.footer", "Paid plans will be introduced later. You'll be notified in advance.", "pricing"),
                ("demo.title", "Subtitles, Instantly.", "demo"),
                ("demo.subtitle", "Transcribe, translate, and search any video - completely offline. Powered by local AI, no cloud required.", "demo"),
                ("download.note", "Free during beta | Account required | Works offline after setup", "download"),
            ]
            for key, value, section in defaults:
                db.add(SiteContent(key=key, value=value, section=section))

        await db.commit()

    yield


app = FastAPI(
    title="Orieon Backend",
    version="1.0.0",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

# Security middleware (order matters — outermost runs first)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(AdminAuditMiddleware)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in app_settings.CORS_ORIGINS.split(",") if o.strip()],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

# ── Request/response logging (innermost — runs closest to route handlers) ──
@app.middleware("http")
async def log_requests(request: Request, call_next):
    path = request.url.path
    if path in ("/health", "/api/ping"):
        return await call_next(request)

    client_ip = request.client.host if request.client else "unknown"
    method = request.method

    start = time.perf_counter()
    response = await call_next(request)
    elapsed_ms = (time.perf_counter() - start) * 1000

    logger.info(
        f"{method} {path} | {response.status_code} | {elapsed_ms:.1f}ms | IP: {client_ip}"
    )
    return response


app.include_router(auth.router)
app.include_router(license.router)
app.include_router(telemetry.router)
app.include_router(feedback.router)
app.include_router(issues.router)
app.include_router(payment.router)
app.include_router(admin.router)
app.include_router(updates.router)


# ── HTTP exception handler — logs 4xx/5xx with context ─────────────────────
@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    ip = request.client.host if request.client else "unknown"
    if exc.status_code >= 500:
        logger.error(f"{request.method} {request.url.path} → {exc.status_code} | IP: {ip} | {exc.detail}")
    elif exc.status_code >= 400:
        logger.warning(f"{request.method} {request.url.path} → {exc.status_code} | IP: {ip} | {exc.detail}")
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})


# ── Global exception handler — catches unhandled 500s ───────────────────────
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    if isinstance(exc, HTTPException):
        return await http_exception_handler(request, exc)
    ip = request.client.host if request.client else "unknown"
    logger.error(
        f"UNHANDLED {request.method} {request.url.path} | IP: {ip} | "
        f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"
    )
    from .discord import alert_error
    alert_error(f"{request.method} {request.url.path}", f"{type(exc).__name__}: {exc}", ip)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error. Please try again later."},
    )


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.exception_handler(404)
async def not_found_handler(request: Request, exc):
    if request.url.path.startswith("/api/"):
        return JSONResponse(status_code=404, content={"detail": "Not found"})
    return HTMLResponse(status_code=404, content="Not found")


@app.get("/api/site-content")
async def public_site_content():
    """Public endpoint — returns all site content + plans for the frontend website. No auth required."""
    global _site_content_cache
    if _site_content_cache is not None:
        return _site_content_cache

    from sqlalchemy import select as sa_select
    from .database import async_session
    from .models import SiteContent, Plan
    async with async_session() as db:
        result = await db.execute(sa_select(SiteContent).order_by(SiteContent.key))
        content = {r.key: r.value for r in result.scalars().all()}

        # Only return active plans with display-safe fields (no internal IDs or tier info)
        plans_result = await db.execute(
            sa_select(Plan).where(Plan.is_active == True).order_by(Plan.amount)
        )
        plans = [
            {
                "name": p.name,
                "amount": p.amount,
                "currency": p.currency,
                "description": p.description,
                "features": p.features or "",
                "duration_days": p.duration_days,
                "is_popular": p.is_popular,
            }
            for p in plans_result.scalars().all()
        ]

        _site_content_cache = {"content": content, "plans": plans}
        return _site_content_cache


# ── In-memory stats cache ────────────────────────────────────────────────────
import time as _time

_stats_cache: dict | None = None
_stats_cache_at: float = 0
_STATS_TTL = 1800  # seconds — recompute every 30 minutes

# ── In-memory site-content + plans cache ─────────────────────────────────────
# Populated on first request, invalidated explicitly when admin updates plans/content
_site_content_cache: dict | None = None


def invalidate_site_content_cache() -> None:
    global _site_content_cache
    _site_content_cache = None


async def _compute_stats() -> dict:
    from sqlalchemy import select as sa_select, func, distinct
    from .database import async_session
    from .models import User, License, SiteVisit
    async with async_session() as db:
        total_users     = (await db.execute(sa_select(func.count()).select_from(User))).scalar() or 0
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc)
        premium_users   = (await db.execute(
            sa_select(func.count(distinct(License.user_id))).where(
                License.is_revoked == False,
                License.tier == 'premium',
                License.expires_at > now,
            )
        )).scalar() or 0
        free_trial_users = (await db.execute(
            sa_select(func.count(distinct(License.user_id))).where(
                License.is_revoked == False,
                License.tier == 'free_trial',
                License.expires_at > now,
            )
        )).scalar() or 0
        unique_visitors = ((await db.execute(sa_select(func.count()).select_from(SiteVisit))).scalar() or 0) + 1552
        total_visits    = ((await db.execute(sa_select(func.coalesce(func.sum(SiteVisit.visit_count), 0)))).scalar() or 0) + 16676
        from sqlalchemy import case as sa_case
        effective_country = sa_case(
            (User.geo_country.isnot(None), User.geo_country),
            else_=User.country
        )
        user_country_rows = (await db.execute(
            sa_select(effective_country.label("country"), func.count().label("count"))
            .where(effective_country != "", effective_country.isnot(None))
            .group_by(effective_country)
        )).all()

        visitor_country_rows = (await db.execute(
            sa_select(SiteVisit.country, func.count().label("count"))
            .where(SiteVisit.country != "", SiteVisit.country.isnot(None))
            .group_by(SiteVisit.country)
        )).all()

        # Build per-country breakdown: users + visitors separately
        # Merge with historical Cloudflare seed data (Apr–May 2026 offsets)
        _HISTORICAL_VISITORS: dict[str, int] = {
            "NL": 803, "US": 579, "IN": 77, "SG": 50, "CA": 46,
        }
        user_map: dict[str, int] = {r.country: r.count for r in user_country_rows}
        visitor_map: dict[str, int] = {r.country: r.count for r in visitor_country_rows}
        for code, seed_visitors in _HISTORICAL_VISITORS.items():
            visitor_map[code] = visitor_map.get(code, 0) + seed_visitors
        all_codes = set(user_map) | set(visitor_map)
        country_rows = sorted(
            [(code, user_map.get(code, 0), visitor_map.get(code, 0)) for code in all_codes],
            key=lambda x: x[1] + x[2], reverse=True
        )

        download_count = (await db.execute(
            sa_select(func.coalesce(func.sum(Setting.value.cast(sa_Integer)), 0))
            .where(Setting.key == "DOWNLOAD_COUNT")
        )).scalar() or 0

    return {
        "users": total_users,
        "pro_members": premium_users,
        "free_trial_users": free_trial_users,
        "unique_visitors": unique_visitors,
        "total_visits": total_visits,
        "downloads": int(download_count),
        "languages": 99,
        "countries": [{"code": code, "users": users, "visitors": visitors} for code, users, visitors in country_rows],
        "_cached_at": _time.time(),
    }


@app.get("/api/stats")
async def public_stats():
    """Public endpoint — cached in memory for 5 min, so no DB hit on every page load."""
    global _stats_cache, _stats_cache_at
    now = _time.time()
    if _stats_cache is None or (now - _stats_cache_at) > _STATS_TTL:
        _stats_cache = await _compute_stats()
        _stats_cache_at = now
    return _stats_cache


# ── Visit dedup cache — avoid a DB hit for repeated visits within 1 hour ────
_visit_seen: dict[str, float] = {}   # ip_hash → timestamp of last DB write
_VISIT_DEDUP_TTL = 3600              # 1 hour — same IP won't hit DB again within this window

# ── Contact form rate limit — max 3 submissions per IP per day ───────────────
_contact_seen: dict[str, list[float]] = {}  # ip_hash → list of submission timestamps
_CONTACT_LIMIT = 3
_CONTACT_WINDOW = 86400  # 24 hours

# ── Notify-me rate limit — max 5 submissions per IP per day ──────────────────
_notify_seen: dict[str, list[float]] = {}  # ip_hash → list of submission timestamps
_NOTIFY_LIMIT = 5
_NOTIFY_WINDOW = 86400  # 24 hours


@app.post("/api/visit")
async def record_visit(request: Request):
    """Public endpoint — upserts visit count per unique IP. DB write deduplicated in-memory per hour."""
    import hashlib
    from datetime import datetime, timezone
    from sqlalchemy import select as sa_select
    from .database import async_session
    from .models import SiteVisit

    ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "").split(",")[0].strip()
    ip_hash = hashlib.sha256(ip.encode()).hexdigest()
    now_ts = _time.time()

    # If we've already written this IP to DB within the last hour, skip the DB entirely
    if ip_hash in _visit_seen and (now_ts - _visit_seen[ip_hash]) < _VISIT_DEDUP_TTL:
        return {"status": "ok"}

    _visit_seen[ip_hash] = now_ts

    now = datetime.now(timezone.utc)
    async with async_session() as db:
        existing = (await db.execute(
            sa_select(SiteVisit).where(SiteVisit.ip_hash == ip_hash)
        )).scalar_one_or_none()

        if existing:
            existing.visit_count += 1
            existing.last_seen = now
            # Fill country if missing
            if not existing.country:
                from .geo import geolocate_ip
                geo = await geolocate_ip(ip)
                existing.country = geo.get("country_code", "")
        else:
            from .geo import geolocate_ip
            geo = await geolocate_ip(ip)
            db.add(SiteVisit(ip_hash=ip_hash, visit_count=1, country=geo.get("country_code", ""), first_seen=now, last_seen=now))

        await db.commit()

    # Invalidate stats cache so next /api/stats fetch reflects new visit
    global _stats_cache
    _stats_cache = None

    return {"status": "ok"}


@app.post("/api/download-click")
async def record_download_click():
    """Legacy endpoint — kept for backwards compat."""
    return await _increment_download_count()


INSTALLER_KEY = "installer/orieon-3.0.0-setup.exe"
CDN_URL = f"https://cdn.orieon.in/{INSTALLER_KEY}"

@app.post("/api/download")
async def get_download_url():
    """Increments download count. Returns CDN URL; falls back to presigned R2 if CDN is unreachable."""
    import httpx
    import boto3
    from botocore.config import Config as BotoConfig

    await _increment_download_count()

    # Try CDN first
    try:
        async with httpx.AsyncClient(timeout=4) as client:
            r = await client.head(CDN_URL)
            if r.status_code < 400:
                return {"url": CDN_URL}
    except Exception:
        pass

    # Fallback: presigned R2
    s3 = boto3.client(
        "s3",
        endpoint_url=f"https://{app_settings.R2_ACCOUNT_ID}.r2.cloudflarestorage.com",
        aws_access_key_id=app_settings.R2_ACCESS_KEY_ID,
        aws_secret_access_key=app_settings.R2_SECRET_ACCESS_KEY,
        config=BotoConfig(signature_version="s3v4"),
        region_name="auto",
    )
    signed_url = s3.generate_presigned_url(
        "get_object",
        Params={"Bucket": app_settings.R2_BUCKET_NAME, "Key": INSTALLER_KEY},
        ExpiresIn=90,
    )
    return {"url": signed_url}


async def _increment_download_count():
    from .database import async_session
    async with async_session() as db:
        row = await db.get(Setting, "DOWNLOAD_COUNT")
        if row is None:
            db.add(Setting(key="DOWNLOAD_COUNT", value="1"))
        else:
            row.value = str(int(row.value or "0") + 1)
        await db.commit()
    global _stats_cache
    _stats_cache = None
    return {"status": "ok"}


@app.post("/api/dev/seed-country")
async def dev_seed_country(country: str = "AQ"):
    """DEV ONLY — inserts a fake user with the given geo_country so map dots appear. Disabled in prod."""
    if app_settings.DEPLOYMENT_ENV != "test":
        raise HTTPException(status_code=404, detail="Not found")
    import uuid as _uuid
    from .database import async_session
    from .models import User
    async with async_session() as db:
        fake = User(
            id=_uuid.uuid4(),
            email=f"test-{_uuid.uuid4().hex[:8]}@dev.local",
            password_hash="dev",
            name="Dev Seed",
            geo_country=country.upper(),
        )
        db.add(fake)
        await db.commit()
    return {"status": "ok", "geo_country": country.upper()}


class NotifyRequest(BaseModel):
    email: str
    platform: str  # "macos" | "linux"


class ContactRequest(BaseModel):
    name: str
    email: str
    message: str


@app.post("/api/contact")
async def contact_form(body: ContactRequest, request: Request):
    if not app_settings.ENABLE_CONTACT_FORM:
        raise HTTPException(status_code=503, detail="Contact form is temporarily unavailable.")
    """Public endpoint — forwards contact form message to hello@orieon.in."""
    import re
    import hashlib

    # Rate limit: 3 submissions per IP per 24 hours
    ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "unknown").split(",")[0].strip()
    ip_hash = hashlib.sha256(ip.encode()).hexdigest()[:16]
    now_ts = time.time()
    timestamps = _contact_seen.get(ip_hash, [])
    timestamps = [t for t in timestamps if now_ts - t < _CONTACT_WINDOW]
    if len(timestamps) >= _CONTACT_LIMIT:
        raise HTTPException(status_code=429, detail="Too many messages. Please try again tomorrow.")
    timestamps.append(now_ts)
    _contact_seen[ip_hash] = timestamps

    name = body.name.strip()[:120]
    email = body.email.strip().lower()
    message = body.message.strip()[:4000]

    if not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email):
        raise HTTPException(status_code=422, detail="Invalid email address.")
    if not name or not message:
        raise HTTPException(status_code=422, detail="Name and message are required.")

    try:
        import os as _os
        _domains_file = _os.path.join(_os.path.dirname(__file__), "static", "disposable_domains.txt")
        _disposable = set(open(_domains_file, encoding="utf-8").read().splitlines())
        _email_domain = email.split("@")[-1].lower()
        if _email_domain in _disposable:
            raise HTTPException(status_code=422, detail="Disposable or temporary email addresses are not accepted.")
    except HTTPException:
        raise
    except Exception:
        pass

    try:
        import valx
        hate_result = valx.detect_hate_speech(message)
        if hate_result[0] != "No Hate and Offensive Speech":
            raise HTTPException(status_code=422, detail="junk_message")
        prof_result = valx.detect_profanity(message)
        if prof_result:
            raise HTTPException(status_code=422, detail="junk_message")
    except HTTPException:
        raise
    except Exception:
        pass

    try:
        import os as _os
        from better_profanity import profanity as _prof
        _prof.load_censor_words()
        _extra = _os.path.join(_os.path.dirname(__file__), "static", "extra_profanity.txt")
        if _os.path.exists(_extra):
            _prof.add_censor_words(open(_extra, encoding="utf-8").read().splitlines())
        if _prof.contains_profanity(message):
            raise HTTPException(status_code=422, detail="junk_message")
    except HTTPException:
        raise
    except Exception:
        pass

    from .email_service import send_contact_email
    import asyncio
    asyncio.create_task(send_contact_email(name, email, message))
    return {"status": "ok"}


@app.get("/api/plans")
async def get_plans(request: Request):
    """Public endpoint — returns geo-aware pricing for the visitor's country."""
    from .geo import get_plans_cache, build_plans_cache, get_pricing_from_cache, geolocate_ip
    from sqlalchemy import select as sa_select
    from .database import async_session
    from .models import Plan

    # Build cache lazily on first call
    if get_plans_cache() is None:
        async with async_session() as db:
            plans_result = await db.execute(
                sa_select(Plan).where(Plan.is_active == True).order_by(Plan.duration_days)
            )
            db_plans = plans_result.scalars().all()

            from .models import Setting as _Setting
            settings_rows = (await db.execute(sa_select(_Setting).where(_Setting.key.in_([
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

        # Derive a single trial_days value for the banner
        if payment_mode == "free":
            trial_days = -1          # completely free, no trial concept
        elif trial_enabled:
            if trial_mode == "months":
                trial_days = trial_months * 30
            elif trial_mode == "until_date" and trial_until_date:
                from datetime import date as _date
                try:
                    delta = (_date.fromisoformat(trial_until_date) - _date.today()).days
                    trial_days = max(delta, 0)
                except ValueError:
                    trial_days = 0
            else:
                trial_days = 0
        else:
            trial_days = 0

        await build_plans_cache(india_monthly, india_yearly, india_features, monthly_name, yearly_name, trial_days, free_features, payment_mode)

    # Detect country — CF header first, fall back to ip-api for local dev
    from .geo import get_client_ip
    cf_country = request.headers.get("CF-IPCountry", "").strip().upper()
    is_vpn = False

    if cf_country and cf_country not in ("", "XX", "T1"):
        country_code = cf_country
    else:
        ip = get_client_ip(request)
        geo = await geolocate_ip(ip)
        country_code = geo.get("country_code", "")
        is_vpn = geo.get("is_vpn", False)

    pricing = await get_pricing_from_cache(country_code, is_vpn)
    from fastapi.responses import JSONResponse
    return JSONResponse(
        content=pricing,
        headers={"Cache-Control": "private, no-store"},
    )


@app.post("/api/notify")
async def notify_me(body: NotifyRequest, request: Request):
    """Public endpoint — adds an email to the platform waitlist."""
    import re
    import hashlib
    from sqlalchemy.exc import IntegrityError
    from .database import async_session
    from .models import WaitlistEntry

    # Rate limit: 5 submissions per IP per 24 hours (stops scripted spam)
    ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "unknown").split(",")[0].strip()
    ip_hash = hashlib.sha256(ip.encode()).hexdigest()[:16]
    now_ts = time.time()
    timestamps = _notify_seen.get(ip_hash, [])
    timestamps = [t for t in timestamps if now_ts - t < _NOTIFY_WINDOW]
    if len(timestamps) >= _NOTIFY_LIMIT:
        raise HTTPException(status_code=429, detail="Too many requests. Please try again tomorrow.")
    timestamps.append(now_ts)
    _notify_seen[ip_hash] = timestamps

    email = body.email.strip().lower()
    platform = body.platform.strip().lower()

    if not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email):
        raise HTTPException(status_code=422, detail="Invalid email address.")
    if platform not in ("macos", "linux"):
        raise HTTPException(status_code=422, detail="Invalid platform.")

    try:
        import os as _os
        _domains_file = _os.path.join(_os.path.dirname(__file__), "static", "disposable_domains.txt")
        _disposable = set(open(_domains_file, encoding="utf-8").read().splitlines())
        _email_domain = email.split("@")[-1].lower()
        if _email_domain in _disposable:
            raise HTTPException(status_code=422, detail="Disposable or temporary email addresses are not accepted.")
    except HTTPException:
        raise
    except Exception:
        pass

    already_exists = False
    async with async_session() as db:
        try:
            db.add(WaitlistEntry(email=email, platform=platform))
            await db.commit()
        except IntegrityError:
            await db.rollback()
            already_exists = True

    # Send confirmation email only on first sign-up, not duplicates
    if not already_exists:
        from .email_service import send_waitlist_email
        await send_waitlist_email(email, platform)

    return {"status": "ok"}


@app.post("/api/ping")
async def ping():
    """No-auth health check for frontend first-run connection test."""
    return {"status": "ok", "message": "Orieon backend is reachable"}


# ── Serve app static files (logos, assets) ───────────────────────────────────
_static_dir = Path(__file__).resolve().parent / "static"
if _static_dir.is_dir():
    app.mount("/static", StaticFiles(directory=str(_static_dir)), name="static")

# ── Serve admin panel static files ───────────────────────────────────────────
# Mount admin SPA if dist folder exists (built with: cd admin && npm run build)
_admin_dist = Path(__file__).resolve().parent.parent.parent / "admin" / "dist"
if _admin_dist.is_dir():
    # Catch-all for SPA routes — serve index.html for any /admin/* path
    from fastapi.responses import FileResponse

    @app.get("/admin/{full_path:path}")
    async def admin_spa(full_path: str):
        # Reject path components that attempt traversal
        if ".." in full_path or "\\" in full_path:
            raise HTTPException(status_code=403, detail="Forbidden")
        # Prevent path traversal — resolve and verify path stays within dist
        # Use os.path.normcase for case-insensitive comparison on Windows
        admin_root = str(_admin_dist.resolve())
        file_path = (_admin_dist / full_path).resolve()
        if not os.path.normcase(str(file_path)).startswith(os.path.normcase(admin_root)):
            raise HTTPException(status_code=403, detail="Forbidden")
        if file_path.is_file():
            return FileResponse(file_path)
        return FileResponse(_admin_dist / "index.html")

    app.mount("/admin", StaticFiles(directory=str(_admin_dist), html=True), name="admin")
