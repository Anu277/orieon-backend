"""Scheduled maintenance jobs, triggered by Cloud Scheduler (or any external cron).

Not under /api/admin — those routes require an interactive AdminSession, which
Cloud Scheduler can't produce. These endpoints instead check a static shared
secret (CRON_SECRET) passed in a header, set once in Cloud Scheduler's job config.
"""

import logging
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Header, HTTPException
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..database import get_db
from ..models import Notification

logger = logging.getLogger("orieon.jobs")

router = APIRouter(prefix="/api/internal/jobs", tags=["internal-jobs"])

NOTIFICATION_MAX_AGE_DAYS = 30


def _require_cron_secret(x_cron_secret: str) -> None:
    if not x_cron_secret or x_cron_secret != settings.CRON_SECRET:
        raise HTTPException(status_code=403, detail="Invalid or missing cron secret")


@router.post("/cleanup-notifications")
async def cleanup_notifications(
    x_cron_secret: str = Header(default=""),
    db: AsyncSession = Depends(get_db),
):
    """Delete notifications older than NOTIFICATION_MAX_AGE_DAYS.

    Cascades (ON DELETE CASCADE) automatically remove matching rows from
    notification_reads and notification_web_reads — no separate cleanup
    needed for those tables.
    """
    _require_cron_secret(x_cron_secret)

    cutoff = datetime.now(timezone.utc) - timedelta(days=NOTIFICATION_MAX_AGE_DAYS)

    result = await db.execute(delete(Notification).where(Notification.created_at < cutoff))
    await db.commit()
    deleted = result.rowcount or 0

    logger.info(f"cleanup-notifications: deleted {deleted} notifications older than {NOTIFICATION_MAX_AGE_DAYS} days")
    return {"ok": True, "deleted": deleted}
