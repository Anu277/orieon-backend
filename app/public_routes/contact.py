"""Public contact-form endpoint."""

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from ..config import settings as app_settings
from ..moderation import reject_disposable_email, reject_profanity_or_hate
from ..security import rate_store

router = APIRouter()

# ── Contact form rate limit — max 3 submissions per IP per day ───────────────
# Reuses the shared Redis-backed sliding-window limiter (security.rate_store)
# instead of its own dict — same sliding-window semantics, shared across instances.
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
    allowed, _retry_after = await rate_store.check(f"contact:{ip_hash}", _CONTACT_LIMIT, _CONTACT_WINDOW)
    if not allowed:
        raise HTTPException(status_code=429, detail="Too many messages. Please try again tomorrow.")

    name = body.name.strip()[:120]
    email = body.email.strip().lower()
    message = body.message.strip()[:4000]

    if not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email):
        raise HTTPException(status_code=422, detail="Invalid email address.")
    if not name or not message:
        raise HTTPException(status_code=422, detail="Name and message are required.")

    reject_disposable_email(email)
    reject_profanity_or_hate(message)

    from ..email_service import send_contact_email
    import asyncio
    asyncio.create_task(send_contact_email(name, email, message))
    return {"status": "ok"}
