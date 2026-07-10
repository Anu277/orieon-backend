"""Public platform-waitlist endpoint."""

import time

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

router = APIRouter()

# ── Notify-me rate limit — max 5 submissions per IP per day ──────────────────
_notify_seen: dict[str, list[float]] = {}  # ip_hash → list of submission timestamps
_NOTIFY_LIMIT = 5
_NOTIFY_WINDOW = 86400  # 24 hours


class NotifyRequest(BaseModel):
    email: str
    platform: str  # "macos" | "linux"


@router.post("/api/notify")
async def notify_me(body: NotifyRequest, request: Request):
    """Public endpoint — adds an email to the platform waitlist."""
    import re
    import hashlib
    from sqlalchemy.exc import IntegrityError
    from ..database import async_session
    from ..models import WaitlistEntry

    # Rate limit: 5 submissions per IP per 24 hours (stops scripted spam)
    ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "unknown").split(",")[0].strip()
    ip_hash = hashlib.sha256(ip.encode()).hexdigest()[:16]
    now_ts = time.time()
    timestamps = _notify_seen.get(ip_hash, [])
    timestamps = [t for t in timestamps if now_ts - t < _NOTIFY_WINDOW]
    if len(timestamps) >= _NOTIFY_LIMIT:
        raise HTTPException(status_code=429, detail="Too many requests. Please try again tomorrow.")
    timestamps.append(now_ts)
    _notify_seen[ip_hash] = timestamps

    email = body.email.strip().lower()
    platform = body.platform.strip().lower()

    if not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email):
        raise HTTPException(status_code=422, detail="Invalid email address.")
    if platform not in ("macos", "linux"):
        raise HTTPException(status_code=422, detail="Invalid platform.")

    try:
        import os as _os
        _domains_file = _os.path.join(_os.path.dirname(__file__), "..", "static", "disposable_domains.txt")
        _disposable = set(open(_domains_file, encoding="utf-8").read().splitlines())
        _email_domain = email.split("@")[-1].lower()
        if _email_domain in _disposable:
            raise HTTPException(status_code=422, detail="Disposable or temporary email addresses are not accepted.")
    except HTTPException:
        raise
    except Exception:
        pass

    already_exists = False
    async with async_session() as db:
        try:
            db.add(WaitlistEntry(email=email, platform=platform))
            await db.commit()
        except IntegrityError:
            await db.rollback()
            already_exists = True

    # Send confirmation email only on first sign-up, not duplicates
    if not already_exists:
        from ..email_service import send_waitlist_email
        await send_waitlist_email(email, platform)

    return {"status": "ok"}
