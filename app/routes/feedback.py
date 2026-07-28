"""Feedback route: review submission from Orieon desktop app."""

import logging
import re
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..database import get_db
from ..geo import get_client_ip
from ..models import Device, Notification, Review
from ..moderation import reject_profanity_or_hate
from ..rate_limit_helper import require_rate_limit
from ..redis_client import get_redis
from ..security import log_security_alert

router = APIRouter(prefix="/api/feedback", tags=["feedback"])
logger = logging.getLogger("orieon.feedback")

# Device ID format: alphanumeric + hyphens, 8-128 chars (covers HWIDs, UUIDs, etc.)
DEVICE_ID_RE = re.compile(r'^[a-zA-Z0-9\-]{8,128}$')
# Simple email regex for basic validation
EMAIL_RE = re.compile(r'^[^@\s]{1,64}@[^@\s]{1,255}$')


class FeedbackRequest(BaseModel):
    device_id: str
    name: str = ""
    email: str = ""
    rating: int
    review: str
    feedback: str = ""
    timestamp: str
    signature: str

    @field_validator('device_id')
    @classmethod
    def validate_device_id(cls, v: str) -> str:
        v = v.strip()
        if not DEVICE_ID_RE.match(v):
            raise ValueError('Invalid device ID format')
        return v

    @field_validator('name')
    @classmethod
    def validate_name(cls, v: str) -> str:
        return v.strip()[:80]

    @field_validator('email')
    @classmethod
    def validate_email(cls, v: str) -> str:
        v = v.strip()
        if v and not EMAIL_RE.match(v):
            raise ValueError('Invalid email format')
        return v[:320]

    @field_validator('review')
    @classmethod
    def validate_review(cls, v: str) -> str:
        if len(v) > 5000:
            raise ValueError('Review text too long (max 5000 chars)')
        return v

    @field_validator('feedback')
    @classmethod
    def validate_feedback(cls, v: str) -> str:
        if len(v) > 5000:
            raise ValueError('Feedback text too long (max 5000 chars)')
        return v


@router.post("")
async def submit_feedback(
    body: FeedbackRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    # 1. Validate rating range
    if not 1 <= body.rating <= 5:
        raise HTTPException(400, "Rating must be between 1 and 5")

    if not body.review.strip():
        raise HTTPException(400, "Review text is required")

    if not body.device_id.strip():
        raise HTTPException(400, "Device ID is required")

    # 2. Verify timestamp is within allowed window
    try:
        client_time = datetime.strptime(body.timestamp, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        )
    except ValueError:
        raise HTTPException(400, "Invalid timestamp format")

    now = datetime.now(timezone.utc)
    ip = get_client_ip(request)
    age_seconds = abs((now - client_time).total_seconds())
    if age_seconds > settings.REVIEW_MAX_AGE_SECONDS:
        import asyncio
        asyncio.create_task(log_security_alert(
            alert_type="expired_replay",
            severity="high",
            source_ip=ip,
            endpoint="/api/feedback",
            device_id=body.device_id,
            details=f"Replay attempt: {int(age_seconds)}s old (max {settings.REVIEW_MAX_AGE_SECONDS}s)",
        ))
        raise HTTPException(403, "Request expired")

    # 3. Rate limits: per-IP (3/day) AND per-device (3/day)
    ip_rl_key = f"feedback-submit:{ip}"
    await require_rate_limit(ip_rl_key, 3, 86400, "Too many review submissions. Please wait {retry_after} seconds.")

    device_rl_key = f"feedback-device:{body.device_id}"
    await require_rate_limit(device_rl_key, 3, 86400, "Too many review submissions from this device. Please wait {retry_after} seconds.")

    # 4. Upsert — update existing review if present, insert if new (only 1 review per device stored)
    existing_result = await db.execute(
        select(Review).where(Review.device_id == body.device_id)
    )
    existing_review = existing_result.scalar_one_or_none()

    # 5. Profanity / hate-speech check on review text
    import html
    reject_profanity_or_hate(body.review.strip())

    # 6. Store the review (sanitize text fields — strip HTML tags)
    safe_review = html.escape(body.review.strip())
    safe_feedback = html.escape(body.feedback.strip()) if body.feedback else ""
    safe_email = html.escape(body.email.strip()) if body.email else ""
    safe_name = html.escape(body.name.strip()) if body.name else ""

    # Lookup user_id + name from device (app users); website users have web- prefix
    user_id_for_review = None
    user_name_for_review = safe_name  # use provided name first
    device_result2 = await db.execute(select(Device).where(Device.hardware_id == body.device_id))
    d2 = device_result2.scalar_one_or_none()
    if d2 and d2.user_id:
        from ..models import User as UserModel
        u2 = await db.get(UserModel, d2.user_id)
        if u2:
            user_id_for_review = u2.id
            if not user_name_for_review:
                user_name_for_review = u2.name

    if existing_review:
        existing_review.name = user_name_for_review
        existing_review.email = safe_email
        existing_review.rating = body.rating
        existing_review.review = safe_review
        existing_review.feedback = safe_feedback
        existing_review.client_timestamp = client_time
        existing_review.ip_address = ip
        existing_review.created_at = datetime.now(timezone.utc)
    else:
        db.add(Review(
            device_id=body.device_id,
            user_id=user_id_for_review,
            name=user_name_for_review,
            email=safe_email,
            rating=body.rating,
            review=safe_review,
            feedback=safe_feedback,
            client_timestamp=client_time,
            ip_address=ip,
        ))

    # Send thank-you notification — reuse device lookup from above (d2)
    if d2 and d2.user_id:
        from datetime import timedelta
        # Get user's personality for the right tone
        from ..models import User as UserModel
        from ..personality import get_msg
        user_for_notif = await db.get(UserModel, d2.user_id)
        p = user_for_notif.personality if user_for_notif else 'friendly'
        db.add(Notification(
            title=get_msg(p, "review_thanks_title"),
            message=get_msg(p, "review_thanks_body", {"rating": str(body.rating)}),
            type="info",
            target="specific_user",
            target_user_id=d2.user_id,
            expires_at=datetime.now(timezone.utc) + timedelta(days=30),
        ))

    await db.commit()

    # Discord alert — new review
    from ..discord import alert_review
    alert_review(body.rating, safe_review)

    return {"ok": True, "message": "Thank you for your review"}


import json as _json
import time as _time

# Cache keyed by (page, per_page). Served first on every request; the DB is
# only queried when the cache is empty or older than _REVIEWS_CACHE_TTL.
# This keeps the public reviews section available (up to 24h stale) even if the
# DB is briefly unreachable, instead of the section silently vanishing on the frontend.
#
# Redis-backed with two keys per page: a "fresh" key that expires after the
# TTL (drives the recompute decision) and a "stale" key that never expires on
# its own (always overwritten with the latest good result), so a DB outage
# can still serve the last known reviews — same behavior as the original
# single-dict in-memory cache. Falls back to a local dict without REDIS_URL.
_REVIEWS_CACHE_TTL = 86400  # 24 hours
_local_reviews_cache: dict[tuple[int, int], tuple[float, dict]] = {}


def _reviews_cache_keys(page: int, per_page: int) -> tuple[str, str]:
    return (f"cache:reviews:fresh:{page}:{per_page}", f"cache:reviews:stale:{page}:{per_page}")


@router.get("")
async def get_reviews(
    page: int = 1,
    per_page: int = 6,
    db: AsyncSession = Depends(get_db),
):
    """Public endpoint — returns reviews from pro users or website submissions (web- device), paginated.
    Cache-first: serves the in-memory cache when fresh (<24h), refetching from the DB otherwise.
    If the DB call fails and a cache entry exists (even if stale), that stale entry is served
    rather than erroring out."""
    from ..models import License
    from sqlalchemy import func, and_, or_

    per_page = min(per_page, 20)
    offset = (page - 1) * per_page
    cache_key = (page, per_page)

    redis = get_redis()
    fresh_key, stale_key = _reviews_cache_keys(page, per_page)
    redis_ok = redis is not None

    if redis_ok:
        try:
            cached_fresh = await redis.get(fresh_key)
            if cached_fresh is not None:
                return _json.loads(cached_fresh)
        except Exception:
            # Redis reachable-but-broken (e.g. connection reset by Upstash idle
            # timeout) — fall through to the local-dict path exactly like
            # "Redis not configured", instead of letting this 500.
            redis_ok = False

    if not redis_ok:
        local_cached = _local_reviews_cache.get(cache_key)
        if local_cached and (_time.time() - local_cached[0]) < _REVIEWS_CACHE_TTL:
            return local_cached[1]

    try:
        # Show: any user with a non-revoked license (any tier, including free_trial) OR website submissions (device_id starts with 'web-')
        licensed_user_subq = (
            select(License.user_id)
            .where(License.is_revoked == False)
            .distinct()
            .scalar_subquery()
        )

        base_where = and_(
            or_(
                Review.user_id.in_(licensed_user_subq),
                Review.device_id.like("web-%"),
            ),
            Review.review != "",
        )

        total_result = await db.execute(select(func.count()).select_from(Review).where(base_where))
        total = total_result.scalar_one()

        rows_result = await db.execute(
            select(Review)
            .where(base_where)
            .order_by(Review.created_at.desc())
            .offset(offset)
            .limit(per_page)
        )
        rows = rows_result.scalars().all()

        response = {
            "total": total,
            "page": page,
            "per_page": per_page,
            "pages": max(1, -(-total // per_page)),
            "reviews": [
                {
                    "id": str(r.id),
                    "name": r.name or "Orieon User",
                    "rating": r.rating,
                    "review": r.review,
                    "created_at": r.created_at.isoformat() if r.created_at else None,
                }
                for r in rows
            ],
        }
        wrote_to_redis = False
        if redis is not None:
            try:
                serialized = _json.dumps(response)
                pipe = redis.pipeline()
                pipe.set(fresh_key, serialized, ex=_REVIEWS_CACHE_TTL)
                pipe.set(stale_key, serialized)  # no TTL — last known good
                await pipe.execute()
                wrote_to_redis = True
            except Exception:
                # Redis write failed but we already have a good DB response —
                # don't let a broken cache write turn a successful request into
                # a 500. Fall back to the local dict so at least this instance
                # has something to serve next time.
                logger.warning("[reviews] Redis write failed, using local cache fallback", exc_info=True)
        if not wrote_to_redis:
            _local_reviews_cache[cache_key] = (_time.time(), response)
        return response
    except Exception:
        # DB unreachable — serve stale cache if we have any, rather than a hard error.
        if redis is not None:
            try:
                stale = await redis.get(stale_key)
                if stale is not None:
                    return _json.loads(stale)
            except Exception:
                logger.warning("[reviews] Redis also unreachable while serving stale fallback", exc_info=True)
        local_cached = _local_reviews_cache.get(cache_key)
        if local_cached:
            return local_cached[1]
        raise


@router.get("/status/{device_id}")
async def review_status(device_id: str, request: Request, db: AsyncSession = Depends(get_db)):
    """Check if a device has already submitted a review. Used on app startup to sync state."""
    device_id = device_id.strip()
    if not device_id or not DEVICE_ID_RE.match(device_id):
        raise HTTPException(400, "Invalid device ID")

    # Per-IP rate limit: 10 requests per minute (prevents enumeration)
    ip = get_client_ip(request) or "unknown"
    ip_key = f"ip:{ip}:/api/feedback/status"
    await require_rate_limit(ip_key, 10, 60, "Too many requests. Please wait {retry_after} seconds.")

    existing = await db.execute(
        select(Review).where(Review.device_id == device_id)
    )
    review = existing.scalar_one_or_none()
    return {
        "reviewed": review is not None,
        "rating": review.rating if review else None,
    }
