"""Download-URL + download-count endpoints."""

import boto3
from botocore.config import Config as BotoConfig
from fastapi import APIRouter, BackgroundTasks, HTTPException, Request

from ..config import settings as app_settings
from ..database import async_session
from ..models import Setting
from ..rate_limit_helper import require_rate_limit
from .stats import invalidate_stats_cache

router = APIRouter()

INSTALLER_KEYS = {
    "vulkan": "installer/orieon-3.0.0-vulkan-setup.exe",
    "cuda": "installer/orieon-3.0.0-cuda-setup.exe",
}
PRESIGNED_URL_TTL_SECONDS = 6 * 60 * 60  # 6 hours — frontend must re-request after this


async def _increment_download_count():
    async with async_session() as db:
        row = await db.get(Setting, "DOWNLOAD_COUNT")
        if row is None:
            db.add(Setting(key="DOWNLOAD_COUNT", value="1"))
        else:
            row.value = str(int(row.value or "0") + 1)
        await db.commit()
    invalidate_stats_cache()


def _ip(request: Request) -> str:
    return request.headers.get("x-forwarded-for", request.client.host if request.client else "").split(",")[0].strip()


def _r2_client():
    return boto3.client(
        "s3",
        endpoint_url=f"https://{app_settings.R2_ACCOUNT_ID}.r2.cloudflarestorage.com",
        aws_access_key_id=app_settings.R2_ACCESS_KEY_ID,
        aws_secret_access_key=app_settings.R2_SECRET_ACCESS_KEY,
        config=BotoConfig(signature_version="s3v4"),
        region_name="auto",
    )


@router.post("/api/download-click")
async def record_download_click(request: Request, background_tasks: BackgroundTasks):
    """Legacy endpoint — kept for backwards compat."""
    require_rate_limit(f"download-click:{_ip(request)}", 20, 60, "Too many requests. Please wait {retry_after} seconds.")
    background_tasks.add_task(_increment_download_count)
    return {"status": "ok"}


@router.post("/api/download/{variant}")
async def get_download_url(variant: str, request: Request, background_tasks: BackgroundTasks):
    """Returns a time-limited, rate-limited presigned R2 URL for the given installer variant
    ("vulkan" or "cuda"). The frontend must re-request once the URL expires — no permanent
    public link is exposed."""
    installer_key = INSTALLER_KEYS.get(variant)
    if installer_key is None:
        raise HTTPException(404, "Unknown installer variant")

    require_rate_limit(f"download:{_ip(request)}", 10, 60, "Too many requests. Please wait {retry_after} seconds.")
    background_tasks.add_task(_increment_download_count)

    s3 = _r2_client()
    signed_url = s3.generate_presigned_url(
        "get_object",
        Params={"Bucket": app_settings.R2_BUCKET_NAME, "Key": installer_key},
        ExpiresIn=PRESIGNED_URL_TTL_SECONDS,
    )
    return {"url": signed_url, "expires_in": PRESIGNED_URL_TTL_SECONDS}
