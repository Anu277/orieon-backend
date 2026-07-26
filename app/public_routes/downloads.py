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
    "vulkan": "installer/orieon-3.1.0-vulkan-setup.exe",
    "cuda": "installer/orieon-3.1.0-cuda-setup.exe",
}
PRESIGNED_URL_TTL_SECONDS = 6 * 60 * 60  # 6 hours — frontend must re-request after this

# Model keys match model_config.json's whisper_models/other_models keys, for
# the two model files hosted on our own R2 bucket (embeddings come from HF directly).
MODEL_KEYS = {
    "whisper_small": "models/orieon-core-a.dat",
    "whisper_large-v3-q5_0": "models/orieon-core-b.dat",
    "llm": "models/orieon-q25-1.5b-q4km.dat",
}
MODEL_URL_TTL_SECONDS = 24 * 60 * 60  # 24 hours — these are large (400MB-1.1GB), give slow connections room


async def _increment_download_count():
    async with async_session() as db:
        row = await db.get(Setting, "DOWNLOAD_COUNT")
        if row is None:
            db.add(Setting(key="DOWNLOAD_COUNT", value="1"))
        else:
            row.value = str(int(row.value or "0") + 1)
        await db.commit()
    await invalidate_stats_cache()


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
    await require_rate_limit(f"download-click:{_ip(request)}", 20, 60, "Too many requests. Please wait {retry_after} seconds.")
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

    await require_rate_limit(f"download:{_ip(request)}", 10, 60, "Too many requests. Please wait {retry_after} seconds.")
    background_tasks.add_task(_increment_download_count)

    s3 = _r2_client()
    signed_url = s3.generate_presigned_url(
        "get_object",
        Params={"Bucket": app_settings.R2_BUCKET_NAME, "Key": installer_key},
        ExpiresIn=PRESIGNED_URL_TTL_SECONDS,
    )
    return {"url": signed_url, "expires_in": PRESIGNED_URL_TTL_SECONDS}


@router.get("/api/models/download-urls")
async def get_model_download_urls(request: Request):
    """Returns fresh presigned R2 URLs for every self-hosted AI model, keyed to match
    model_config.json's model keys. Called by the desktop app instead of using the
    (now-removed) public cdn.orieon.in model links directly."""
    await require_rate_limit(f"model-urls:{_ip(request)}", 10, 60, "Too many requests. Please wait {retry_after} seconds.")

    s3 = _r2_client()
    urls = {
        key: s3.generate_presigned_url(
            "get_object",
            Params={"Bucket": app_settings.R2_BUCKET_NAME, "Key": object_key},
            ExpiresIn=MODEL_URL_TTL_SECONDS,
        )
        for key, object_key in MODEL_KEYS.items()
    }
    return {"urls": urls, "expires_in": MODEL_URL_TTL_SECONDS}
