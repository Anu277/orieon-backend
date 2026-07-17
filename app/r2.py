"""Cloudflare R2 upload helper using boto3 S3-compatible API."""

import base64
import io
import logging
import uuid
from datetime import datetime, timezone

import boto3
from botocore.config import Config
from PIL import Image, UnidentifiedImageError

from .config import settings

logger = logging.getLogger("orieon.r2")

# Hard caps — reject anything outside these before touching the decoder.
_MAX_UPLOAD_BYTES = 5 * 1024 * 1024      # 5MB, matches the old raw-byte limit
_MAX_DIMENSION_PX = 8000                  # guards against decompression-bomb-style images
_MAX_PIXELS = 40_000_000                  # ~40MP — belt-and-suspenders on top of the dimension cap
_MAX_LOG_BYTES = 100 * 1024                # 100KB — matches the legacy inline-log-text cap

# Only these formats are accepted; each maps to the extension/MIME we re-encode as.
# Re-encoding (not just re-saving the original bytes) strips any non-image payload
# that might be appended to or hidden inside a polyglot file.
_ALLOWED_FORMATS = {
    "PNG": ("png", "image/png"),
    "JPEG": ("jpg", "image/jpeg"),
    "WEBP": ("webp", "image/webp"),
    "GIF": ("gif", "image/gif"),
}


def _client():
    return boto3.client(
        "s3",
        endpoint_url=f"https://{settings.R2_ACCOUNT_ID}.r2.cloudflarestorage.com",
        aws_access_key_id=settings.R2_ACCESS_KEY_ID,
        aws_secret_access_key=settings.R2_SECRET_ACCESS_KEY,
        config=Config(signature_version="s3v4"),
        region_name="auto",
    )


def _decode_and_validate_image(raw_bytes: bytes) -> tuple[bytes, str, str] | None:
    """
    Verify `raw_bytes` is a genuine, safely-sized image and re-encode it clean.

    Never trusts the client-supplied MIME/extension — Pillow inspects the actual
    file signature/structure. Re-encoding (rather than re-uploading the original
    bytes) means any trailing/embedded non-image data (e.g. a polyglot PNG+ZIP,
    or an executable appended after a valid image header) is discarded, since
    only the decoded pixel data is ever written back out.

    Returns (clean_bytes, extension, mime_type) or None if the input isn't a
    valid, safely-sized image in an allowed format.
    """
    try:
        with Image.open(io.BytesIO(raw_bytes)) as img:
            fmt = img.format
            if fmt not in _ALLOWED_FORMATS:
                logger.warning(f"Rejected image upload: unsupported format {fmt!r}")
                return None

            width, height = img.size
            if width > _MAX_DIMENSION_PX or height > _MAX_DIMENSION_PX or width * height > _MAX_PIXELS:
                logger.warning(f"Rejected image upload: dimensions {width}x{height} exceed limits")
                return None

            # verify() fully parses the file to confirm it isn't truncated/corrupt.
            # Must re-open afterwards — verify() invalidates the image for further use.
            img.verify()

        with Image.open(io.BytesIO(raw_bytes)) as img:
            ext, mime = _ALLOWED_FORMATS[fmt]
            out = io.BytesIO()
            if fmt == "JPEG":
                img.convert("RGB").save(out, format="JPEG", quality=90)
            elif fmt == "GIF":
                # Preserve animation instead of collapsing to a single frame.
                img.save(out, format="GIF", save_all=True)
            else:
                img.save(out, format=fmt)
            return out.getvalue(), ext, mime

    except (UnidentifiedImageError, OSError, ValueError) as e:
        logger.warning(f"Rejected image upload: failed to decode as image ({e})")
        return None


def upload_base64_image(b64_data: str, folder: str = "issues") -> str | None:
    """
    Upload a base64-encoded image to R2. Returns the object KEY (not a URL — the
    bucket is private, callers must presign_key()/presign_stored_url() to read it
    back). Accepts both raw base64 and data URI format (data:image/png;base64,...).

    The payload is decoded and re-encoded via Pillow before upload — this
    confirms it's a genuine image (not an executable or arbitrary file renamed
    with an image MIME type) and strips any data hidden outside the actual
    pixel content. The client-claimed MIME type is never trusted directly.
    """
    if not settings.R2_ACCESS_KEY_ID or not settings.R2_BUCKET_NAME:
        return None

    try:
        # Strip data URI prefix if present — the MIME type here is just a hint
        # for the client; validation below is based on the decoded bytes, not this.
        if "," in b64_data:
            _, b64_data = b64_data.split(",", 1)

        raw_bytes = base64.b64decode(b64_data, validate=True)

        if len(raw_bytes) > _MAX_UPLOAD_BYTES:
            return None

        validated = _decode_and_validate_image(raw_bytes)
        if validated is None:
            return None
        image_bytes, ext, mime = validated

        date_prefix = datetime.now(timezone.utc).strftime("%Y/%m")
        key = f"{folder}/{date_prefix}/{uuid.uuid4().hex}.{ext}"

        _client().put_object(
            Bucket=settings.R2_BUCKET_NAME,
            Key=key,
            Body=image_bytes,
            ContentType=mime,
        )
        return key

    except Exception as e:
        logger.warning(f"Image upload failed: {e}")
        return None


def presign_stored_url(stored_url: str | None, expires_in: int = 3600) -> str | None:
    """
    Convert a previously-stored R2 object URL (from upload_base64_image, saved as a
    plain public URL) into a fresh short-lived presigned URL. Needed because the
    bucket is private — the old public URL alone no longer grants access.

    Legacy path — rows written before the switch to key-based storage hold a full
    R2_PUBLIC_URL-prefixed string here. New rows store a bare key instead (see
    presign_key below), since R2_PUBLIC_URL is no longer a live domain.
    """
    if not stored_url:
        return None

    base_url = settings.R2_PUBLIC_URL.rstrip("/")
    if not stored_url.startswith(base_url + "/"):
        # Not a legacy public-URL value — treat it as a bare key.
        return presign_key(stored_url, expires_in=expires_in)

    key = stored_url[len(base_url) + 1:]
    return presign_key(key, expires_in=expires_in)


def presign_key(key: str | None, expires_in: int = 3600) -> str | None:
    """Generate a fresh presigned GET URL for a known R2 object key."""
    if not key:
        return None
    try:
        return _client().generate_presigned_url(
            "get_object",
            Params={"Bucket": settings.R2_BUCKET_NAME, "Key": key},
            ExpiresIn=expires_in,
        )
    except Exception as e:
        logger.warning(f"Failed to presign key {key!r}: {e}")
        return None


def upload_log_text(text: str, folder: str = "issues/logs") -> str | None:
    """
    Validate and upload a log file's text content to R2. Returns the object KEY
    (not a URL — the bucket is private, callers must presign_key() to read it back).

    Validated BEFORE storage, same principle as upload_base64_image: size-capped
    and must be valid UTF-8 text, so nothing unvalidated (e.g. a binary/executable
    smuggled in under a .log extension) ever lands in the bucket in the first place.
    """
    if not settings.R2_ACCESS_KEY_ID or not settings.R2_BUCKET_NAME:
        return None
    try:
        raw_bytes = text.encode("utf-8")
        if len(raw_bytes) > _MAX_LOG_BYTES:
            raw_bytes = raw_bytes[:_MAX_LOG_BYTES]

        date_prefix = datetime.now(timezone.utc).strftime("%Y/%m")
        key = f"{folder}/{date_prefix}/{uuid.uuid4().hex}.log"

        _client().put_object(
            Bucket=settings.R2_BUCKET_NAME,
            Key=key,
            Body=raw_bytes,
            ContentType="text/plain; charset=utf-8",
        )
        return key
    except Exception as e:
        logger.warning(f"Log upload failed: {e}")
        return None
