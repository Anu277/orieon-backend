"""Checkout token exchange, the browser-facing checkout page (inline HTML),
and the SSE payment-status stream."""

import asyncio
import json
import logging
import re
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse, StreamingResponse
from pydantic import BaseModel, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...config import settings
from ...database import get_db
from ...db_concurrency import db_write_slot
from ...deps import get_current_user, require_app_client
from ...models import CheckoutToken, License, Payment, Plan, User
from ...redis_client import get_redis
from .plans import _format_amount_display, _resolve_geo, get_paddle_prices, get_plan, _yearly_strike_fields

router = APIRouter()
logger = logging.getLogger("orieon.payment.checkout")

CHECKOUT_SITE_URL = "https://orieon.in"
CHECKOUT_TOKEN_TTL = timedelta(minutes=5)  # must match the window checked in razorpay.py/paddle.py's "recent_token" guard


# ── SSE payment bus ────────────────────────────────────────────────────────────
# Backed by a Redis list per user (RPUSH from the webhook/verify path, BLPOP
# from the SSE handler below) so the webhook and the browser's open SSE
# connection don't need to land on the same Cloud Run instance. Falls back to
# a local asyncio.Queue when REDIS_URL isn't configured (local dev only —
# does NOT work across instances without Redis).
_local_payment_queues: dict[str, asyncio.Queue] = {}

_PAYMENT_QUEUE_TTL = 60  # seconds — self-cleans if nobody ever BLPOPs (tab closed before payment completed)


async def _notify_payment(user_id: str, payload: dict):
    redis = get_redis()
    if redis is not None:
        try:
            key = f"payment:{user_id}"
            pipe = redis.pipeline()
            pipe.rpush(key, json.dumps(payload))
            pipe.expire(key, _PAYMENT_QUEUE_TTL)
            await pipe.execute()
            return
        except Exception:
            # Redis unreachable — the SSE stream's own BLPOP will degrade to
            # keepalive and the frontend's poll-based fallback still catches
            # the completed payment; don't let this raise into the
            # webhook/verify caller (a paid transaction must still succeed).
            logger.warning(f"[payment-notify] Redis error notifying user={user_id}", exc_info=True)
    q = _local_payment_queues.get(str(user_id))
    if q:
        q.put_nowait(payload)


# ── Schemas ────────────────────────────────────────────────────────────────────
# Plan existence/active-state is validated against the DB inside each route
# (via get_plan()) rather than a hardcoded allowlist, so new plans created in
# the admin panel work without a code change. Pydantic validators here only
# check format, since they run before a DB session is available.

_PLAN_ID_RE = re.compile(r'^[a-z0-9_]{1,50}$')


class CheckoutTokenRequest(BaseModel):
    hardware_id: str = ""
    plan_id: str = ""

    @field_validator("plan_id")
    @classmethod
    def validate_plan_id(cls, v: str) -> str:
        if v and not _PLAN_ID_RE.match(v):
            raise ValueError(f"Invalid plan_id format: {v!r}")
        return v


# ── Checkout token (app → browser) ────────────────────────────────────────────

@router.post("/checkout-token")
async def create_checkout_token(
    body: CheckoutTokenRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: None = Depends(require_app_client),
):
    # Rate limit: 10 checkout attempts per user per hour (payment endpoints had
    # no rate limiting at all before — this is the first authenticated step in
    # the whole payment flow, so gating it here covers checkout-order too)
    from ...security import rate_store
    rl_key = f"checkout-token:{current_user.id}"
    allowed, retry_after = await rate_store.check(rl_key, 10, 3600)
    if not allowed:
        raise HTTPException(status_code=429, detail=f"Too many checkout attempts. Try again in {retry_after}s.")

    if body.plan_id and await get_plan(db, body.plan_id) is None:
        raise HTTPException(400, f"Invalid plan_id: {body.plan_id!r}")

    async with db_write_slot():
        token = secrets.token_urlsafe(48)
        expires = datetime.now(timezone.utc) + CHECKOUT_TOKEN_TTL
        ct = CheckoutToken(token=token, user_id=current_user.id, device_id=body.hardware_id, expires_at=expires)
        db.add(ct)
        await db.commit()
    plan_param = f"&plan={body.plan_id}" if body.plan_id else ""
    return {
        "token": token,
        "expires_in": int(CHECKOUT_TOKEN_TTL.total_seconds()),
        "checkout_url": f"{settings.EFFECTIVE_BACKEND_URL}/api/payment/checkout?token={token}{plan_param}",
    }


@router.post("/exchange-token")
async def exchange_checkout_token(request: Request, db: AsyncSession = Depends(get_db)):
    body = await request.json()
    token = body.get("token", "")
    if not token:
        raise HTTPException(400, "Missing token")

    async with db_write_slot():
        return await _exchange_checkout_token_impl(request, db, token)


async def _exchange_checkout_token_impl(request: Request, db: AsyncSession, token: str):
    result = await db.execute(
        select(CheckoutToken).where(CheckoutToken.token == token).with_for_update()
    )
    ct = result.scalar_one_or_none()
    if not ct:
        raise HTTPException(404, "Invalid token")
    if ct.used:
        raise HTTPException(410, "Token already used")
    if ct.expires_at < datetime.now(timezone.utc):
        raise HTTPException(410, "Token expired")

    ct.used = True
    await db.commit()

    user = await db.get(User, ct.user_id)
    if not user:
        raise HTTPException(404, "User not found")

    existing_lic_result = await db.execute(
        select(License)
        .where(License.user_id == user.id, License.is_revoked == False)
        .order_by(License.issued_at.desc())
    )
    existing_lic = existing_lic_result.scalars().first()
    if existing_lic and existing_lic.expires_at > datetime.now(timezone.utc):
        days_left = (existing_lic.expires_at - datetime.now(timezone.utc)).days

        # Fetch payment method from latest captured payment
        pay_result = await db.execute(
            select(Payment)
            .where(Payment.user_id == user.id, Payment.status == "captured")
            .order_by(Payment.captured_at.desc())
        )
        pay = pay_result.scalars().first()
        payment_method_display = ""
        if pay:
            if pay.card_last4:
                brand = pay.card_brand.title() if pay.card_brand else "Card"
                payment_method_display = f"{brand} •••• {pay.card_last4}"
            elif pay.payment_method:
                payment_method_display = pay.payment_method.upper()
            elif pay.payment_provider == "paddle":
                payment_method_display = "Paddle"

        return {
            "already_subscribed": True,
            "tier": existing_lic.tier,
            "expires_at": existing_lic.expires_at.isoformat(),
            "days_remaining": days_left,
            "user_id": str(user.id),
            "email": user.email,
            "name": user.name or "",
            "payment_method": payment_method_display,
            "payment_provider": pay.payment_provider if pay else "",
        }

    # Geo-aware plans — India reads the live `plans` DB table; everywhere
    # else reads live from Paddle's own catalog (see get_plans() above for
    # the same pattern, kept in sync).
    geo = await _resolve_geo(request)
    country = geo.get("country_code", "")
    is_vpn = geo.get("is_vpn", False)
    is_india = country.upper() == "IN" and not is_vpn

    if is_india:
        provider = "razorpay"
        pub_key = settings.RAZORPAY_KEY_ID
        result = await db.execute(
            select(Plan).where(Plan.is_active == True).order_by(Plan.duration_days)
        )
        db_plans = result.scalars().all()
        plans = []
        for p in db_plans:
            entry = {
                "id": p.id, "name": p.name, "price": _format_amount_display(p.amount, p.currency),
                "amount": p.amount, "amount_paise": p.amount, "currency": p.currency,
                "duration_days": p.duration_days, "tier": p.tier, "popular": p.is_popular,
                "description": p.description,
            }
            yearly_strike, yearly_savings = _yearly_strike_fields(p.amount, p.currency, p.duration_days, db_plans)
            if yearly_strike is not None:
                entry["yearly_strike"] = yearly_strike
                entry["yearly_savings"] = yearly_savings
            plans.append(entry)
    else:
        provider = "paddle"
        pub_key = settings.PADDLE_SELLER_ID
        paddle_plans = await get_paddle_prices()
        plans = [
            {**p, "price": _format_amount_display(p["amount"], p["currency"]),
             "amount_paise": p["amount"], "popular": p["duration_days"] >= 365}
            for p in paddle_plans
        ]

    currency = "INR" if is_india else (plans[0]["currency"] if plans else "USD")
    return {
        "user_id": str(user.id),
        "email": user.email,
        "name": user.name or "",
        "device_id": ct.device_id,
        "provider": provider,
        "pub_key": pub_key,
        "currency": currency,
        "country_code": country,
        "is_vpn": is_vpn,
        "plans": plans,
        # Real deadline for the checkout session, not a fresh 5-minute countdown —
        # lets the frontend timer absorb page-load lag instead of restarting at 5:00.
        "session_expires_at": ct.expires_at.isoformat(),
    }


# ── License status + SSE stream ────────────────────────────────────────────────

@router.get("/payment-stream")
async def payment_stream(request: Request, token: str = "", db: AsyncSession = Depends(get_db)):
    from ...license_utils import verify_session_token
    if not token:
        raise HTTPException(401, "Missing token")
    claims = verify_session_token(token)
    if not claims:
        raise HTTPException(401, "Invalid or expired token")
    current_user = await db.get(User, claims["sub"])
    if not current_user:
        raise HTTPException(404, "User not found")

    uid = str(current_user.id)
    redis = get_redis()

    async def event_stream():
        if redis is not None:
            key = f"payment:{uid}"
            while True:
                try:
                    item = await redis.blpop(key, timeout=25)
                except Exception as e:
                    # Redis unreachable mid-stream — don't crash the SSE connection,
                    # degrade to keepalive-only. The frontend's own poll-based
                    # fallback (checking /api/payment/license-status) still works;
                    # this loop keeps retrying BLPOP in case Redis recovers.
                    logger.warning(f"payment-stream BLPOP failed for user={uid}, degrading to keepalive: {e}")
                    if await request.is_disconnected():
                        return
                    yield ": keepalive\n\n"
                    await asyncio.sleep(5)
                    continue
                if item is None:
                    if await request.is_disconnected():
                        return
                    yield ": keepalive\n\n"
                    continue
                _, raw_payload = item
                yield f"data: {raw_payload}\n\n"
                return

        # No Redis configured — local single-instance fallback
        q: asyncio.Queue = asyncio.Queue(maxsize=1)
        _local_payment_queues[uid] = q
        try:
            while True:
                try:
                    payload = await asyncio.wait_for(q.get(), timeout=25)
                    yield f"data: {json.dumps(payload)}\n\n"
                    return
                except asyncio.TimeoutError:
                    if await request.is_disconnected():
                        return
                    yield ": keepalive\n\n"
        finally:
            _local_payment_queues.pop(uid, None)

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# ── Checkout page (served to browser) ─────────────────────────────────────────

@router.get("/checkout")
async def checkout_page(token: str = "", plan: str = ""):
    if not token or not re.match(r'^[A-Za-z0-9_\-]+$', token):
        return RedirectResponse(f"{CHECKOUT_SITE_URL}/checkout", status_code=302)
    if plan and not re.match(r'^[A-Za-z0-9_\-]+$', plan):
        plan = ""
    plan_param = f"&plan={plan}" if plan else ""
    return RedirectResponse(f"{CHECKOUT_SITE_URL}/checkout?token={token}{plan_param}", status_code=302)
