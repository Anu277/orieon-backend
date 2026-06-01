"""Feedback route: review submission from Orieon desktop app."""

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
from ..security import log_security_alert

router = APIRouter(prefix="/api/feedback", tags=["feedback"])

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
    from ..security import rate_store
    ip_rl_key = f"feedback-submit:{ip}"
    ip_allowed, ip_retry = rate_store.check(ip_rl_key, 3, 86400)
    if not ip_allowed:
        raise HTTPException(429, f"Too many review submissions. Please wait {ip_retry} seconds.")

    device_rl_key = f"feedback-device:{body.device_id}"
    dev_allowed, dev_retry = rate_store.check(device_rl_key, 3, 86400)
    if not dev_allowed:
        raise HTTPException(429, f"Too many review submissions from this device. Please wait {dev_retry} seconds.")

    # 4. Upsert — update existing review if present, insert if new (only 1 review per device stored)
    existing_result = await db.execute(
        select(Review).where(Review.device_id == body.device_id)
    )
    existing_review = existing_result.scalar_one_or_none()

    # 5. Profanity / hate-speech check on review text
    import html
    _check_text = body.review.strip()
    try:
        import valx
        if valx.detect_hate_speech(_check_text)[0] != "No Hate and Offensive Speech":
            raise HTTPException(422, "junk_message")
        if valx.detect_profanity(_check_text):
            raise HTTPException(422, "junk_message")
    except HTTPException:
        raise
    except Exception:
        pass
    try:
        import os as _os
        from better_profanity import profanity as _prof
        _prof.load_censor_words()
        _extra = _os.path.join(_os.path.dirname(__file__), "..", "static", "extra_profanity.txt")
        if _os.path.exists(_extra):
            _prof.add_censor_words(open(_extra, encoding="utf-8").read().splitlines())
        if _prof.contains_profanity(_check_text):
            raise HTTPException(422, "junk_message")
    except HTTPException:
        raise
    except Exception:
        pass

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


@router.get("")
async def get_reviews(
    page: int = 1,
    per_page: int = 6,
    db: AsyncSession = Depends(get_db),
):
    """Public endpoint — returns reviews from pro users or website submissions (web- device), paginated."""
    from ..models import License
    from sqlalchemy import func, and_, or_

    per_page = min(per_page, 20)
    offset = (page - 1) * per_page

    # Show: pro license users OR website submissions (device_id starts with 'web-')
    pro_user_subq = (
        select(License.user_id)
        .where(License.tier != "free_trial", License.is_revoked == False)
        .distinct()
        .scalar_subquery()
    )

    base_where = and_(
        or_(
            Review.user_id.in_(pro_user_subq),
            Review.device_id.like("web-%"),
        ),
        Review.review != "",
        Review.rating >= 4,  # only 4-5 star reviews shown publicly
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

    return {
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


@router.get("/status/{device_id}")
async def review_status(device_id: str, request: Request, db: AsyncSession = Depends(get_db)):
    """Check if a device has already submitted a review. Used on app startup to sync state."""
    device_id = device_id.strip()
    if not device_id or not DEVICE_ID_RE.match(device_id):
        raise HTTPException(400, "Invalid device ID")

    # Per-IP rate limit: 10 requests per minute (prevents enumeration)
    from ..security import rate_store
    ip = get_client_ip(request) or "unknown"
    ip_key = f"ip:{ip}:/api/feedback/status"
    allowed, retry_after = rate_store.check(ip_key, 10, 60)
    if not allowed:
        raise HTTPException(429, f"Too many requests. Please wait {retry_after} seconds.")

    existing = await db.execute(
        select(Review).where(Review.device_id == device_id)
    )
    review = existing.scalar_one_or_none()
    return {
        "reviewed": review is not None,
        "rating": review.rating if review else None,
    }
