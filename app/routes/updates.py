"""App update check endpoint."""

import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from ..database import get_db
from ..deps import get_setting
from ..rate_limit_helper import require_rate_limit

logger = logging.getLogger("orieon.updates")

router = APIRouter(prefix="/api", tags=["updates"])


@router.get("/version")
async def get_latest_version(request: Request, db: AsyncSession = Depends(get_db)):
    """Returns the latest app version info. App checks this on startup."""
    ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "").split(",")[0].strip()
    await require_rate_limit(f"version:{ip}", 30, 60, "Too many requests. Please wait {retry_after} seconds.")
    version = await get_setting(db, "app_version", "3.1.0")
    download_url = await get_setting(db, "app_download_url", "")
    release_notes = await get_setting(db, "app_release_notes", "Bug fixes and improvements.")
    pub_date = await get_setting(db, "app_release_date", datetime.now(timezone.utc).strftime("%Y-%m-%d"))
    min_version = await get_setting(db, "app_min_version", "1.0.0")  # force update below this

    return {
        "version": version,
        "download_url": download_url,
        "release_notes": release_notes,
        "pub_date": pub_date,
        "min_version": min_version,  # if current < min_version → force update, can't dismiss
    }
