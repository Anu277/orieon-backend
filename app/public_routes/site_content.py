"""Public site-content + plans endpoint for the frontend website, with cache."""

import json

from fastapi import APIRouter
from sqlalchemy import select as sa_select

from ..database import async_session
from ..models import Plan, SiteContent
from ..redis_client import get_redis

router = APIRouter()

# ── Site-content + plans cache (Redis, falls back to local dict) ────────────
# Populated on first request, invalidated explicitly when admin updates plans/content
_SITE_CONTENT_CACHE_KEY = "cache:site_content"
_local_site_content_cache: dict | None = None


async def invalidate_site_content_cache() -> None:
    global _local_site_content_cache
    _local_site_content_cache = None
    redis = get_redis()
    if redis is not None:
        await redis.delete(_SITE_CONTENT_CACHE_KEY)


@router.get("/api/site-content")
async def public_site_content():
    """Public endpoint — returns all site content + plans for the frontend website. No auth required."""
    global _local_site_content_cache
    redis = get_redis()

    if redis is not None:
        cached = await redis.get(_SITE_CONTENT_CACHE_KEY)
        if cached is not None:
            return json.loads(cached)
    elif _local_site_content_cache is not None:
        return _local_site_content_cache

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

        result_payload = {"content": content, "plans": plans}
        if redis is not None:
            await redis.set(_SITE_CONTENT_CACHE_KEY, json.dumps(result_payload))
        else:
            _local_site_content_cache = result_payload
        return result_payload
