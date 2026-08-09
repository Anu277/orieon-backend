"""Public stats endpoint (cached) + visit tracking."""

import hashlib
import json
import logging
import time as _time
from datetime import datetime, timezone

from fastapi import APIRouter, BackgroundTasks, Request
from sqlalchemy import case as sa_case
from sqlalchemy import distinct, func
from sqlalchemy import Integer as sa_Integer
from sqlalchemy import select as sa_select

from ..database import async_session
from ..models import License, Setting, SiteVisit, User
from ..rate_limit_helper import require_rate_limit
from ..redis_client import get_redis

router = APIRouter()
logger = logging.getLogger("orieon.stats")

# ── Stats cache (Redis, falls back to local dict without REDIS_URL) ─────────
_STATS_CACHE_KEY = "cache:stats"
_STATS_TTL = 1800  # seconds — recompute every 30 minutes

_local_stats_cache: dict | None = None
_local_stats_cache_at: float = 0


async def invalidate_stats_cache() -> None:
    global _local_stats_cache
    _local_stats_cache = None
    redis = get_redis()
    if redis is not None:
        try:
            await redis.delete(_STATS_CACHE_KEY)
        except Exception:
            logger.warning("[stats] Redis error during cache invalidation", exc_info=True)


async def _compute_stats() -> dict:
    async with async_session() as db:
        total_users     = (await db.execute(sa_select(func.count()).select_from(User))).scalar() or 0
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


@router.get("/api/stats")
async def public_stats(request: Request):
    """Public endpoint — cached for 30 min (Redis, shared across instances), so no DB hit on every page load."""
    ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "").split(",")[0].strip()
    await require_rate_limit(f"stats:{ip}", 30, 60, "Too many requests. Please wait {retry_after} seconds.")

    redis = get_redis()
    if redis is not None:
        try:
            cached = await redis.get(_STATS_CACHE_KEY)
            if cached is not None:
                return json.loads(cached)
            fresh = await _compute_stats()
            await redis.set(_STATS_CACHE_KEY, json.dumps(fresh), ex=_STATS_TTL)
            return fresh
        except Exception:
            # Redis reachable-but-broken (e.g. connection reset by Upstash idle
            # timeout) — treat exactly like "Redis not configured" rather than
            # letting the request 500. Falls through to the local-dict path.
            logger.warning("[stats] Redis error, falling back to local cache", exc_info=True)

    global _local_stats_cache, _local_stats_cache_at
    now = _time.time()
    if _local_stats_cache is None or (now - _local_stats_cache_at) > _STATS_TTL:
        _local_stats_cache = await _compute_stats()
        _local_stats_cache_at = now
    return _local_stats_cache


# ── Visit dedup — avoid a DB hit for repeated visits within 1 hour ──────────
_VISIT_DEDUP_TTL = 3600              # 1 hour — same IP won't hit DB again within this window
_local_visit_seen: dict[str, float] = {}   # fallback only, used when REDIS_URL isn't set


async def _write_visit(ip: str, ip_hash: str) -> None:
    from ..geo import geolocate_ip

    now = datetime.now(timezone.utc)

    # Resolve geo BEFORE opening the DB session — ip-api.com/ipinfo.io calls
    # take up to ~3s+ each. Doing this inside `async with async_session()`
    # held a pooled connection open for the entire external HTTP round trip,
    # so a burst of concurrent unique visitors could exhaust the pool
    # (QueuePool limit of size 10 overflow 10 reached) well before any of
    # them reached the fast, actual DB write.
    geo_country: str | None = None
    async with async_session() as db:
        existing = (await db.execute(
            sa_select(SiteVisit).where(SiteVisit.ip_hash == ip_hash)
        )).scalar_one_or_none()
        needs_geo = existing is None or not existing.country

    if needs_geo:
        geo = await geolocate_ip(ip)
        geo_country = geo.get("country_code", "")

    async with async_session() as db:
        existing = (await db.execute(
            sa_select(SiteVisit).where(SiteVisit.ip_hash == ip_hash)
        )).scalar_one_or_none()

        if existing:
            existing.visit_count += 1
            existing.last_seen = now
            if not existing.country and geo_country:
                existing.country = geo_country
        else:
            db.add(SiteVisit(ip_hash=ip_hash, visit_count=1, country=geo_country or "", first_seen=now, last_seen=now))

        await db.commit()

    # Invalidate stats cache so next /api/stats fetch reflects new visit
    await invalidate_stats_cache()


@router.post("/api/visit")
async def record_visit(request: Request, background_tasks: BackgroundTasks):
    """Public endpoint — upserts visit count per unique IP. DB write happens in the
    background so the response doesn't wait on it, and is deduplicated per hour
    (Redis-backed, shared across instances; falls back to a local dict without REDIS_URL)."""
    ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "").split(",")[0].strip()
    await require_rate_limit(f"visit:{ip}", 10, 60, "Too many requests. Please wait {retry_after} seconds.")
    ip_hash = hashlib.sha256(ip.encode()).hexdigest()

    redis = get_redis()
    redis_ok = False
    if redis is not None:
        try:
            seen_key = f"visitseen:{ip_hash}"
            # SET ... NX returns None if the key already existed — that's our "already seen" signal
            was_set = await redis.set(seen_key, "1", ex=_VISIT_DEDUP_TTL, nx=True)
            redis_ok = True
            if not was_set:
                return {"status": "ok"}
        except Exception:
            logger.warning("[visit] Redis error, falling back to local dedup", exc_info=True)

    if not redis_ok:
        now_ts = _time.time()
        if ip_hash in _local_visit_seen and (now_ts - _local_visit_seen[ip_hash]) < _VISIT_DEDUP_TTL:
            return {"status": "ok"}
        _local_visit_seen[ip_hash] = now_ts

    background_tasks.add_task(_write_visit, ip, ip_hash)
    return {"status": "ok"}
