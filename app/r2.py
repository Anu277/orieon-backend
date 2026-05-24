"""Cloudflare R2 upload helper using boto3 S3-compatible API."""

import base64
import mimetypes
import uuid
from datetime import datetime, timezone

import boto3
from botocore.config import Config

from .config import settings


def _client():
    return boto3.client(
        "s3",
        endpoint_url=f"https://{settings.R2_ACCOUNT_ID}.r2.cloudflarestorage.com",
        aws_access_key_id=settings.R2_ACCESS_KEY_ID,
        aws_secret_access_key=settings.R2_SECRET_ACCESS_KEY,
        config=Config(signature_version="s3v4"),
        region_name="auto",
    )


def upload_base64_image(b64_data: str, folder: str = "issues") -> str | None:
    """
    Upload a base64-encoded image to R2. Returns the public URL or None on failure.
    Accepts both raw base64 and data URI format (data:image/png;base64,...).
    """
    if not settings.R2_ACCESS_KEY_ID or not settings.R2_BUCKET_NAME:
        return None

    try:
        # Strip data URI prefix if present
        if "," in b64_data:
            header, b64_data = b64_data.split(",", 1)
            # Extract mime type from header e.g. "data:image/png;base64"
            mime = header.split(":")[1].split(";")[0] if ":" in header else "image/jpeg"
        else:
            mime = "image/jpeg"

        image_bytes = base64.b64decode(b64_data)

        # Limit to 5MB
        if len(image_bytes) > 5 * 1024 * 1024:
            return None

        ext = mimetypes.guess_extension(mime) or ".jpg"
        if ext == ".jpe":
            ext = ".jpg"

        date_prefix = datetime.now(timezone.utc).strftime("%Y/%m")
        key = f"{folder}/{date_prefix}/{uuid.uuid4().hex}{ext}"

        _client().put_object(
            Bucket=settings.R2_BUCKET_NAME,
            Key=key,
            Body=image_bytes,
            ContentType=mime,
        )

        base_url = settings.R2_PUBLIC_URL.rstrip("/")
        return f"{base_url}/{key}"

    except Exception:
        return None
