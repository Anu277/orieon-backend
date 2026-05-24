"""App update check endpoint."""

import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from ..database import get_db
from ..deps import get_setting

logger = logging.getLogger("orieon.updates")

router = APIRouter(prefix="/api", tags=["updates"])


@router.get("/version")
async def get_latest_version(db: AsyncSession = Depends(get_db)):
    """Returns the latest app version info. App checks this on startup."""
    version = await get_setting(db, "app_version", "3.0.0")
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
