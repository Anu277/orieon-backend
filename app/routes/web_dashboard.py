"""Dashboard (user.orieon.in) review + issue-report submission.

Mirrors the desktop app's device-signed /api/feedback and /api/issues endpoints,
but authenticates via the dashboard's Bearer session token instead of HMAC device
signing (the browser has no hardware ID to sign with). Reviews/issues submitted
here use a synthetic device_id of "web-{user_id}" so they don't collide with the
same user's desktop-app submissions, and are recognized by the existing web-%
filters used elsewhere (e.g. feedback.py's public review listing).
"""

import html
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..database import get_db
from ..deps import get_current_user
from ..models import IssueReport, License, Notification, Review, User
from ..moderation import reject_profanity_or_hate
from ..rate_limit_helper import require_rate_limit

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])

ALLOWED_CATEGORIES = {'bug', 'feature', 'crash', 'performance', 'other'}


async def _user_has_paid_access(db: AsyncSession, user_id) -> bool:
    """True if the user has a non-revoked, unexpired license above the free tier
    (premium or free_trial — matches the same check used to gate model-key access
    in auth/account.py)."""
    now = datetime.now(timezone.utc)
    lic = (await db.execute(
        select(License)
        .where(
            License.user_id == user_id,
            License.is_revoked == False,
            License.tier != "free",
            License.expires_at > now,
        )
        .limit(1)
    )).scalar_one_or_none()
    return lic is not None


# ── Review ───────────────────────────────────────────────────────────────────

class DashboardReviewRequest(BaseModel):
    rating: int
    review: str
    feedback: str = ""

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


@router.post("/review")
async def submit_dashboard_review(
    body: DashboardReviewRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Submit/update a review from the dashboard. Gated to premium or free_trial users."""
    if not await _user_has_paid_access(db, current_user.id):
        raise HTTPException(403, "Reviews are available to Pro and Trial users only.")

    if not 1 <= body.rating <= 5:
        raise HTTPException(400, "Rating must be between 1 and 5")
    if not body.review.strip():
        raise HTTPException(400, "Review text is required")

    ip = request.client.host if request.client else ""
    require_rate_limit(f"dashboard-review:{current_user.id}", 3, 86400, "Too many review submissions. Please wait {retry_after} seconds.")

    reject_profanity_or_hate(body.review.strip())

    safe_review = html.escape(body.review.strip())
    safe_feedback = html.escape(body.feedback.strip()) if body.feedback else ""
    device_id = f"web-{current_user.id}"

    existing = (await db.execute(select(Review).where(Review.device_id == device_id))).scalar_one_or_none()
    if existing:
        existing.name = current_user.name
        existing.email = current_user.email
        existing.rating = body.rating
        existing.review = safe_review
        existing.feedback = safe_feedback
        existing.client_timestamp = datetime.now(timezone.utc)
        existing.ip_address = ip
        existing.created_at = datetime.now(timezone.utc)
    else:
        db.add(Review(
            device_id=device_id,
            user_id=current_user.id,
            name=current_user.name,
            email=current_user.email,
            rating=body.rating,
            review=safe_review,
            feedback=safe_feedback,
            client_timestamp=datetime.now(timezone.utc),
            ip_address=ip,
        ))

    from ..personality import get_msg
    p = current_user.personality if current_user.personality else 'friendly'
    db.add(Notification(
        title=get_msg(p, "review_thanks_title"),
        message=get_msg(p, "review_thanks_body", {"rating": str(body.rating)}),
        type="info",
        target="specific_user",
        target_user_id=current_user.id,
        expires_at=datetime.now(timezone.utc) + timedelta(days=30),
    ))

    await db.commit()

    from ..discord import alert_review
    alert_review(body.rating, safe_review)

    return {"ok": True, "message": "Thank you for your review"}


@router.get("/reviews")
async def get_my_reviews(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """The current user's own submitted reviews (desktop app + dashboard, most recent first)."""
    rows = (await db.execute(
        select(Review).where(Review.user_id == current_user.id).order_by(Review.created_at.desc())
    )).scalars().all()
    return {
        "reviews": [
            {
                "id": str(r.id),
                "rating": r.rating,
                "review": r.review,
                "feedback": r.feedback,
                "created_at": r.created_at.isoformat() if r.created_at else None,
                "source": "Dashboard" if r.device_id.startswith("web-") else "Desktop App",
            }
            for r in rows
        ]
    }


# ── Issue report ─────────────────────────────────────────────────────────────

class DashboardIssueRequest(BaseModel):
    category: str
    description: str
    context: str = ""
    image: str = ""  # base64 encoded screenshot, optional

    @field_validator('description')
    @classmethod
    def validate_description(cls, v: str) -> str:
        if len(v.strip()) < 5:
            raise ValueError('Description too short')
        if len(v) > 10000:
            raise ValueError('Description too long (max 10000 chars)')
        return v


@router.post("/issue")
async def submit_dashboard_issue(
    body: DashboardIssueRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Submit an issue report from the dashboard. Available to any logged-in user."""
    if body.category.strip().lower() not in ALLOWED_CATEGORIES:
        raise HTTPException(400, "Invalid category")

    ip = request.client.host if request.client else ""
    require_rate_limit(f"dashboard-issue:{current_user.id}", 5, 86400, "Too many reports today. Please try again tomorrow.")

    from ..r2 import upload_base64_image
    image_key = upload_base64_image(body.image, folder="issues") if body.image else None
    if body.image and image_key is None:
        raise HTTPException(400, "Uploaded file is not a valid image or is too large (max 5MB)")

    report = IssueReport(
        device_id=f"web-{current_user.id}",
        user_id=current_user.id,
        user_email=current_user.email,
        category=body.category.strip().lower(),
        description=html.escape(body.description.strip()),
        context=html.escape(body.context.strip()) if body.context else "Dashboard",
        image_url=image_key,
        client_timestamp=datetime.now(timezone.utc),
        ip_address=ip,
    )
    db.add(report)
    await db.commit()

    from ..discord import alert_issue_report
    alert_issue_report(body.category, report.device_id, description=body.description.strip())

    return {"ok": True, "message": "Issue report received"}


@router.get("/issues")
async def get_my_issues(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """The current user's own submitted issue reports (desktop app + dashboard, most recent first)."""
    from ..r2 import presign_stored_url

    rows = (await db.execute(
        select(IssueReport).where(IssueReport.user_id == current_user.id).order_by(IssueReport.created_at.desc())
    )).scalars().all()
    return {
        "issues": [
            {
                "id": str(i.id),
                "ticket_id": i.ticket_id,
                "category": i.category,
                "description": i.description,
                "context": i.context,
                "image_url": presign_stored_url(i.image_url),
                "created_at": i.created_at.isoformat() if i.created_at else None,
                "resolved": i.resolved,
                "source": "Dashboard" if i.device_id.startswith("web-") else "Desktop App",
            }
            for i in rows
        ]
    }
