"""Download-URL + download-count endpoints."""

from fastapi import APIRouter, BackgroundTasks, Request

from ..config import settings as app_settings
from ..database import async_session
from ..models import Setting
from ..rate_limit_helper import require_rate_limit
from .stats import invalidate_stats_cache

router = APIRouter()

INSTALLER_KEY = "installer/orieon-3.0.0-setup.exe"
CDN_URL = f"https://cdn.orieon.in/{INSTALLER_KEY}"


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


@router.post("/api/download-click")
async def record_download_click(request: Request, background_tasks: BackgroundTasks):
    """Legacy endpoint — kept for backwards compat."""
    require_rate_limit(f"download-click:{_ip(request)}", 20, 60, "Too many requests. Please wait {retry_after} seconds.")
    background_tasks.add_task(_increment_download_count)
    return {"status": "ok"}


@router.post("/api/download")
async def get_download_url(request: Request, background_tasks: BackgroundTasks):
    """Increments download count. Returns CDN URL; falls back to presigned R2 if CDN is unreachable."""
    import httpx
    import boto3
    from botocore.config import Config as BotoConfig

    require_rate_limit(f"download:{_ip(request)}", 20, 60, "Too many requests. Please wait {retry_after} seconds.")
    background_tasks.add_task(_increment_download_count)

    # Try CDN first
    try:
        async with httpx.AsyncClient(timeout=4) as client:
            r = await client.head(CDN_URL)
            if r.status_code < 400:
                return {"url": CDN_URL}
    except Exception:
        pass

    # Fallback: presigned R2
    s3 = boto3.client(
        "s3",
        endpoint_url=f"https://{app_settings.R2_ACCOUNT_ID}.r2.cloudflarestorage.com",
        aws_access_key_id=app_settings.R2_ACCESS_KEY_ID,
        aws_secret_access_key=app_settings.R2_SECRET_ACCESS_KEY,
        config=BotoConfig(signature_version="s3v4"),
        region_name="auto",
    )
    signed_url = s3.generate_presigned_url(
        "get_object",
        Params={"Bucket": app_settings.R2_BUCKET_NAME, "Key": INSTALLER_KEY},
        ExpiresIn=90,
    )
    return {"url": signed_url}
