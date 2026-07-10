"""Public contact-form endpoint."""

import time

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from ..config import settings as app_settings

router = APIRouter()

# ── Contact form rate limit — max 3 submissions per IP per day ───────────────
_contact_seen: dict[str, list[float]] = {}  # ip_hash → list of submission timestamps
_CONTACT_LIMIT = 3
_CONTACT_WINDOW = 86400  # 24 hours


class ContactRequest(BaseModel):
    name: str
    email: str
    message: str


@router.post("/api/contact")
async def contact_form(body: ContactRequest, request: Request):
    if not app_settings.ENABLE_CONTACT_FORM:
        raise HTTPException(status_code=503, detail="Contact form is temporarily unavailable.")
    """Public endpoint — forwards contact form message to hello@orieon.in."""
    import re
    import hashlib

    # Rate limit: 3 submissions per IP per 24 hours
    ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "unknown").split(",")[0].strip()
    ip_hash = hashlib.sha256(ip.encode()).hexdigest()[:16]
    now_ts = time.time()
    timestamps = _contact_seen.get(ip_hash, [])
    timestamps = [t for t in timestamps if now_ts - t < _CONTACT_WINDOW]
    if len(timestamps) >= _CONTACT_LIMIT:
        raise HTTPException(status_code=429, detail="Too many messages. Please try again tomorrow.")
    timestamps.append(now_ts)
    _contact_seen[ip_hash] = timestamps

    name = body.name.strip()[:120]
    email = body.email.strip().lower()
    message = body.message.strip()[:4000]

    if not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email):
        raise HTTPException(status_code=422, detail="Invalid email address.")
    if not name or not message:
        raise HTTPException(status_code=422, detail="Name and message are required.")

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

    try:
        import valx
        hate_result = valx.detect_hate_speech(message)
        if hate_result[0] != "No Hate and Offensive Speech":
            raise HTTPException(status_code=422, detail="junk_message")
        prof_result = valx.detect_profanity(message)
        if prof_result:
            raise HTTPException(status_code=422, detail="junk_message")
    except HTTPException:
        raise
    except Exception:
        pass

    try:
        import os as _os
        from better_profanity import profanity as _prof
        _prof.load_censor_words()
        _extra = _os.path.join(_os.path.dirname(__file__), "..", "static", "extra_profanity.txt")
        if _os.path.exists(_extra):
            _prof.add_censor_words(open(_extra, encoding="utf-8").read().splitlines())
        if _prof.contains_profanity(message):
            raise HTTPException(status_code=422, detail="junk_message")
    except HTTPException:
        raise
    except Exception:
        pass

    from ..email_service import send_contact_email
    import asyncio
    asyncio.create_task(send_contact_email(name, email, message))
    return {"status": "ok"}
