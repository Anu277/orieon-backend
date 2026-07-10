"""Public site-content + plans endpoint for the frontend website, with in-memory cache."""

from fastapi import APIRouter
from sqlalchemy import select as sa_select

from ..database import async_session
from ..models import Plan, SiteContent

router = APIRouter()

# ── In-memory site-content + plans cache ─────────────────────────────────────
# Populated on first request, invalidated explicitly when admin updates plans/content
_site_content_cache: dict | None = None


def invalidate_site_content_cache() -> None:
    global _site_content_cache
    _site_content_cache = None


@router.get("/api/site-content")
async def public_site_content():
    """Public endpoint — returns all site content + plans for the frontend website. No auth required."""
    global _site_content_cache
    if _site_content_cache is not None:
        return _site_content_cache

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
