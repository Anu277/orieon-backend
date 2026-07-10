"""Payment routes: geo-aware plans, Razorpay (India) + Paddle (international)."""

import asyncio
import hashlib
import hmac
import json
import logging
import re
import secrets
import string
from datetime import datetime, timedelta, timezone

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Header
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..database import get_db
from ..deps import get_current_user, require_app_client
from ..email_service import send_license_key_email
from ..geo import geolocate_ip, get_client_ip
from ..license_utils import sign_license
from ..models import ActivationCode, CheckoutToken, Device, License, Payment, Plan, User
from ..security import log_security_alert

logger = logging.getLogger("orieon.payment")
router = APIRouter(prefix="/api/payment", tags=["payment"])


async def _resolve_geo(request: Request) -> dict:
    """Geo lookup with DEV_FORCE_COUNTRY override (non-prod only)."""
    if settings.DEV_FORCE_COUNTRY and settings.DEPLOYMENT_ENV != "prod":
        logger.info(f"[geo] DEV_FORCE_COUNTRY override: {settings.DEV_FORCE_COUNTRY}")
        return {"country_code": settings.DEV_FORCE_COUNTRY.upper(), "is_vpn": False}
    ip = _get_client_ip(request)
    return await geolocate_ip(ip)


# ── SSE payment bus ────────────────────────────────────────────────────────────
_payment_queues: dict[str, asyncio.Queue] = {}

def _notify_payment(user_id: str, payload: dict):
    q = _payment_queues.get(str(user_id))
    if q:
        q.put_nowait(payload)


# ── Helpers ────────────────────────────────────────────────────────────────────

def _make_invoice_number(payment_id: str) -> str:
    suffix = hashlib.sha256(payment_id.encode()).hexdigest()[:5].upper()
    return f"INV-{datetime.now(timezone.utc).strftime('%Y%m')}-{suffix}"


def generate_activation_code() -> str:
    chars = string.ascii_uppercase + string.digits
    parts = ["".join(secrets.choice(chars) for _ in range(5)) for _ in range(5)]
    return "ORIEON-" + "-".join(parts)


def _get_client_ip(request: Request) -> str:
    return get_client_ip(request)


def _format_amount_display(amount: int, currency: str) -> str:
    from ..geo import _format_amount
    return _format_amount(amount, currency)


# ── Razorpay helpers ───────────────────────────────────────────────────────────

async def razorpay_request(method: str, path: str, json_data: dict = None) -> dict:
    async with httpx.AsyncClient() as client:
        resp = await client.request(
            method,
            f"https://api.razorpay.com/v1{path}",
            json=json_data,
            auth=(settings.RAZORPAY_KEY_ID, settings.RAZORPAY_KEY_SECRET),
            timeout=15.0,
        )
        if resp.status_code >= 400:
            logger.error(f"Razorpay API error: status={resp.status_code} path={path} body={resp.text}")
            raise HTTPException(502, "Payment gateway error. Please try again.")
        return resp.json()


def verify_razorpay_signature(order_id: str, payment_id: str, signature: str) -> bool:
    expected = hmac.new(
        settings.RAZORPAY_KEY_SECRET.encode(),
        f"{order_id}|{payment_id}".encode(),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, signature)


def verify_razorpay_webhook(body: bytes, signature: str) -> bool:
    if not settings.RAZORPAY_WEBHOOK_SECRET:
        return False
    expected = hmac.new(
        settings.RAZORPAY_WEBHOOK_SECRET.encode(), body, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, signature)


# ── Paddle helpers ────────────────────────────────────────────────────────────

def _paddle_base_url() -> str:
    if settings.PADDLE_SANDBOX:
        return "https://sandbox-api.paddle.com"
    return "https://api.paddle.com"


async def paddle_request(method: str, path: str, json_data: dict = None, params: dict = None) -> dict:
    async with httpx.AsyncClient() as client:
        resp = await client.request(
            method,
            f"{_paddle_base_url()}{path}",
            json=json_data,
            params=params,
            headers={
                "Authorization": f"Bearer {settings.PADDLE_API_KEY}",
                "Content-Type": "application/json",
            },
            timeout=15.0,
        )
        if resp.status_code >= 400:
            logger.error(f"Paddle API error: status={resp.status_code} path={path} body={resp.text}")
            raise HTTPException(502, "Payment gateway error. Please try again.")
        return resp.json()


# Cache Paddle's price catalog briefly — it rarely changes and hitting their
# API on every plan-list/checkout request would add real latency.
_paddle_prices_cache: dict = {"data": None, "fetched_at": 0.0}
_PADDLE_PRICES_CACHE_TTL = 300  # 5 minutes


async def get_paddle_prices() -> list[dict]:
    """Fetch active prices from Paddle's own catalog (international plans
    live entirely in Paddle's dashboard, not in our DB — that table is
    India/Razorpay only). Returns a list of plan-shaped dicts."""
    import time
    now = time.monotonic()
    if _paddle_prices_cache["data"] is not None and (now - _paddle_prices_cache["fetched_at"]) < _PADDLE_PRICES_CACHE_TTL:
        return _paddle_prices_cache["data"]

    try:
        resp = await paddle_request("GET", "/prices", params={"status": "active", "include": "product"})
    except HTTPException:
        # Paddle unreachable — serve stale cache if we have one, else empty
        return _paddle_prices_cache["data"] or []

    plans = []
    for price in resp.get("data", []):
        unit_price = price.get("unit_price", {})
        billing_cycle = price.get("billing_cycle") or {}
        interval = billing_cycle.get("interval", "month")
        frequency = billing_cycle.get("frequency", 1)
        duration_days = 365 if interval == "year" else 30 * frequency
        amount_minor = int(unit_price.get("amount", "0"))
        # Description is authored in Paddle's dashboard as pipe-separated
        # feature bullets (matches the same convention as the India `plans`
        # DB table's `features` column) — e.g. "AI Transcription|AI
        # Translation|GPU-accelerated processing".
        raw_description = price.get("description", "") or ""
        features = [f.strip() for f in re.split(r'\s*\|\s*', raw_description) if f.strip()]
        plans.append({
            "id": price.get("id", ""),
            "name": (price.get("name") or "").strip() or ("Yearly" if interval == "year" else "Monthly"),
            "amount": amount_minor,
            "currency": unit_price.get("currency_code", "USD"),
            "duration_days": duration_days,
            "tier": "premium",
            "description": raw_description,
            "features": features,
        })
    plans.sort(key=lambda p: p["duration_days"])

    _paddle_prices_cache["data"] = plans
    _paddle_prices_cache["fetched_at"] = now
    return plans


async def get_paddle_plan(plan_id: str) -> dict | None:
    """Look up one plan by its Paddle price ID."""
    for p in await get_paddle_prices():
        if p["id"] == plan_id:
            return p
    return None


def verify_paddle_webhook(body: bytes, sig_header: str) -> dict:
    """Verify Paddle webhook signature (HMAC-SHA256 with timestamp)."""
    secret = settings.PADDLE_WEBHOOK_SECRET
    if not secret:
        raise HTTPException(400, "Paddle webhook secret not configured")
    # Paddle sig format: ts=...;h1=...
    parts = {}
    for part in sig_header.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            parts[k] = v
    ts = parts.get("ts", "")
    h1 = parts.get("h1", "")
    if not ts or not h1:
        raise HTTPException(400, "Invalid Paddle signature format")
    signed_payload = f"{ts}:{body.decode()}"
    expected = hmac.new(secret.encode(), signed_payload.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, h1):
        raise HTTPException(400, "Invalid Paddle signature")
    return json.loads(body)


# ── DB plan fallback ───────────────────────────────────────────────────────────

_FALLBACK_PLANS = {
    "premium_yearly":  {"amount": 99900,  "currency": "INR", "description": "Orieon Premium - 1 Year",  "duration_days": 365, "tier": "premium"},
    "premium_monthly": {"amount": 24900,  "currency": "INR", "description": "Orieon Premium - 1 Month", "duration_days": 30,  "tier": "premium"},
}

async def get_plan(db, plan_id: str) -> dict | None:
    """India/Razorpay plans only — reads from the `plans` DB table.
    International/Paddle plans are a separate system, fetched live from
    Paddle's own API (see get_paddle_prices())."""
    plan = await db.get(Plan, plan_id)
    if plan and plan.is_active:
        return {"amount": plan.amount, "currency": plan.currency, "description": plan.description,
                "duration_days": plan.duration_days, "tier": plan.tier}
    return _FALLBACK_PLANS.get(plan_id)


# ── Shared license creation ────────────────────────────────────────────────────

async def _activate_license(
    db: AsyncSession,
    user: User,
    plan: dict,
    plan_key: str,
    payment_id_str: str,
    source: str,
) -> tuple[str, "License", str]:
    """Create ActivationCode + License. Returns (code_str, lic, inv_no)."""
    code_str = generate_activation_code()
    code = ActivationCode(
        code=code_str, tier=plan["tier"], duration_days=plan["duration_days"],
        source=source, payment_id=payment_id_str,
        owner_user_id=user.id, redeemed_by=user.id,
        redeemed_at=datetime.now(timezone.utc),
    )
    db.add(code)

    expires_at = datetime.now(timezone.utc) + timedelta(days=plan["duration_days"])
    dev_result = await db.execute(
        select(Device).where(Device.user_id == user.id).order_by(Device.last_seen.desc())
    )
    device = dev_result.scalar_one_or_none()
    hardware_id = device.hardware_id if device else ""

    # Revoke any existing free_trial licenses for this user — they now have a paid plan
    from sqlalchemy import update as sa_update
    await db.execute(
        sa_update(License)
        .where(License.user_id == user.id, License.tier == "free_trial", License.is_revoked == False)
        .values(is_revoked=True)
    )

    license_key = sign_license(str(user.id), hardware_id, plan["tier"], expires_at)
    lic = License(
        user_id=user.id, license_key=license_key, tier=plan["tier"],
        expires_at=expires_at, hardware_id=hardware_id, activation_code_id=code.id,
    )
    db.add(lic)
    user.has_ever_paid = True
    inv_no = _make_invoice_number(payment_id_str or secrets.token_hex(8))
    return code_str, lic, inv_no, expires_at


# ── Schemas ────────────────────────────────────────────────────────────────────
# Plan existence/active-state is validated against the DB inside each route
# (via get_plan()) rather than a hardcoded allowlist, so new plans created in
# the admin panel work without a code change. Pydantic validators here only
# check format, since they run before a DB session is available.

_PLAN_ID_RE = re.compile(r'^[a-z0-9_]{1,50}$')


class VerifyPaymentRequest(BaseModel):
    razorpay_order_id: str
    razorpay_payment_id: str
    razorpay_signature: str
    user_id: str


class CheckoutTokenRequest(BaseModel):
    hardware_id: str = ""
    plan_id: str = ""

    @field_validator("plan_id")
    @classmethod
    def validate_plan_id(cls, v: str) -> str:
        if v and not _PLAN_ID_RE.match(v):
            raise ValueError(f"Invalid plan_id format: {v!r}")
        return v


# ── GET /api/payment/plans — geo-aware ────────────────────────────────────────

@router.get("/plans")
async def get_plans(request: Request, db: AsyncSession = Depends(get_db)):
    """Return geo-aware pricing. Country detected server-side from IP."""
    from ..models import Setting as _Setting
    payment_mode_row = await db.get(_Setting, "PAYMENT_MODE")
    payment_mode = payment_mode_row.value if payment_mode_row else "paid"

    # Compute free_trial_days for the frontend plan card
    if payment_mode == "free":
        free_trial_days = -1  # everyone gets premium, trial irrelevant
    else:
        trial_enabled_row = await db.get(_Setting, "FREE_TRIAL_ENABLED")
        trial_enabled = (trial_enabled_row.value if trial_enabled_row else "false").lower() == "true"
        if not trial_enabled:
            free_trial_days = 0
        else:
            trial_mode_row = await db.get(_Setting, "FREE_TRIAL_MODE")
            trial_mode = trial_mode_row.value if trial_mode_row else "months"
            if trial_mode == "until_date":
                date_row = await db.get(_Setting, "FREE_TRIAL_UNTIL_DATE")
                until_str = date_row.value if date_row else ""
                if until_str:
                    try:
                        until_dt = datetime.fromisoformat(until_str).replace(tzinfo=timezone.utc)
                        free_trial_days = max(0, (until_dt - datetime.now(timezone.utc)).days)
                    except Exception:
                        free_trial_days = 0
                else:
                    free_trial_days = 0
            else:
                months_row = await db.get(_Setting, "FREE_TRIAL_MONTHS")
                months = int(months_row.value) if months_row and months_row.value else 1
                free_trial_days = months * 30

    desc_row = await db.get(_Setting, "FREE_PLAN_DESCRIPTION")
    free_plan_description = desc_row.value if desc_row else ""

    geo = await _resolve_geo(request)
    country = geo.get("country_code", "")
    is_vpn = geo.get("is_vpn", False)
    is_india = country.upper() == "IN" and not is_vpn

    if is_india:
        provider = "razorpay"
        currency = "INR"
        pub_key = settings.RAZORPAY_KEY_ID

        result = await db.execute(
            select(Plan).where(Plan.is_active == True).order_by(Plan.duration_days)
        )
        db_plans = result.scalars().all()
        plans = []
        for p in db_plans:
            entry = {
                "id": p.id, "name": p.name, "amount": p.amount, "currency": p.currency,
                "price": _format_amount_display(p.amount, p.currency),
                "duration_days": p.duration_days, "tier": p.tier,
                "popular": p.is_popular, "description": p.description,
                "features": [f.strip() for f in re.split(r'\s*\|\s*', p.features or "") if f.strip()],
                "yearly_strike": None, "yearly_savings": None,
            }
            # Preserve the strike/savings display for the yearly plan specifically
            # (compares against the shortest active plan's monthly-equivalent rate).
            if p.duration_days >= 365 and db_plans:
                shortest = min(db_plans, key=lambda x: x.duration_days)
                if shortest.duration_days < 365:
                    periods = round(365 / shortest.duration_days)
                    strike_amount = shortest.amount * periods
                    if strike_amount > p.amount:
                        entry["yearly_strike"] = _format_amount_display(strike_amount, p.currency)
                        entry["yearly_savings"] = _format_amount_display(strike_amount - p.amount, p.currency)
            plans.append(entry)
    else:
        provider = "paddle"
        currency = "USD"
        pub_key = settings.PADDLE_SELLER_ID
        paddle_plans = await get_paddle_prices()
        plans = [
            {**p, "price": _format_amount_display(p["amount"], p["currency"]),
             "popular": p["duration_days"] >= 365, "yearly_strike": None, "yearly_savings": None}
            for p in paddle_plans
        ]
        if plans:
            currency = plans[0]["currency"]

    return {
        "country_code": country,
        "currency": currency,
        "provider": provider,
        "is_vpn": is_vpn,
        "pub_key": pub_key,
        "payment_mode": payment_mode,
        "free_trial_days": free_trial_days,
        "free_plan_description": free_plan_description,
        "plans": plans,
    }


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
    from ..security import rate_store
    rl_key = f"checkout-token:{current_user.id}"
    allowed, retry_after = rate_store.check(rl_key, 10, 3600)
    if not allowed:
        raise HTTPException(status_code=429, detail=f"Too many checkout attempts. Try again in {retry_after}s.")

    if body.plan_id and await get_plan(db, body.plan_id) is None:
        raise HTTPException(400, f"Invalid plan_id: {body.plan_id!r}")

    token = secrets.token_urlsafe(48)
    expires = datetime.now(timezone.utc) + timedelta(minutes=5)
    ct = CheckoutToken(token=token, user_id=current_user.id, device_id=body.hardware_id, expires_at=expires)
    db.add(ct)
    await db.commit()
    plan_param = f"&plan={body.plan_id}" if body.plan_id else ""
    return {
        "token": token,
        "expires_in": 300,
        "checkout_url": f"{settings.EFFECTIVE_BACKEND_URL}/api/payment/checkout?token={token}{plan_param}",
    }


@router.post("/exchange-token")
async def exchange_checkout_token(request: Request, db: AsyncSession = Depends(get_db)):
    body = await request.json()
    token = body.get("token", "")
    if not token:
        raise HTTPException(400, "Missing token")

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
            if p.duration_days >= 365 and db_plans:
                shortest = min(db_plans, key=lambda x: x.duration_days)
                if shortest.duration_days < 365:
                    periods = round(365 / shortest.duration_days)
                    strike_amount = shortest.amount * periods
                    if strike_amount > p.amount:
                        entry["yearly_strike"] = _format_amount_display(strike_amount, p.currency)
                        entry["yearly_savings"] = _format_amount_display(strike_amount - p.amount, p.currency)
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
    }


# ── Razorpay: create order ─────────────────────────────────────────────────────

@router.post("/checkout-order")
async def create_checkout_order(request: Request, db: AsyncSession = Depends(get_db)):
    if settings.MAINTENANCE_MODE:
        raise HTTPException(status_code=503, detail="Payments are temporarily unavailable. Please try again shortly.")
    if not settings.ENABLE_RAZORPAY:
        raise HTTPException(status_code=503, detail="India payments are temporarily unavailable.")
    """Razorpay order from browser checkout page. India only."""
    body = await request.json()
    user_id = body.get("user_id", "")
    plan_key = body.get("plan", "")
    if not user_id or not plan_key:
        raise HTTPException(400, "Missing user_id or plan")
    plan_row = await get_plan(db, plan_key)
    if plan_row is None:
        raise HTTPException(400, f"Invalid plan: {plan_key!r}")

    import uuid as _uuid
    try:
        _uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(400, "Invalid user_id format")

    recent_token = await db.execute(
        select(CheckoutToken).where(
            CheckoutToken.user_id == user_id,
            CheckoutToken.used == True,
            CheckoutToken.created_at > datetime.now(timezone.utc) - timedelta(minutes=10),
        )
    )
    if not recent_token.scalars().first():
        raise HTTPException(403, "No valid checkout session")

    user = await db.get(User, user_id)
    if not user:
        raise HTTPException(404, "User not found")

    # Prevent double-paying: block a new order if the user already holds an
    # active (non-revoked, unexpired) premium license. The frontend already
    # surfaces "already_subscribed", but this enforces it server-side so a
    # direct API call or a UI race can't create a second overlapping order.
    active_lic_result = await db.execute(
        select(License)
        .where(
            License.user_id == user.id,
            License.is_revoked == False,
            License.tier == "premium",
            License.expires_at > datetime.now(timezone.utc),
        )
        .order_by(License.expires_at.desc())
    )
    active_lic = active_lic_result.scalars().first()
    if active_lic:
        days_left = (active_lic.expires_at - datetime.now(timezone.utc)).days
        raise HTTPException(
            409,
            detail=f"You already have an active Premium subscription ({days_left} days remaining). "
                   f"A new payment is not needed.",
        )

    ip = _get_client_ip(request)
    geo = await _resolve_geo(request)

    # Amount comes straight from the plan's own DB row (India/Razorpay only —
    # this route requires provider == razorpay implicitly via the checkout
    # page, so the plan's stored amount/currency is authoritative).
    amount = plan_row["amount"]
    currency = plan_row["currency"]

    dev_result = await db.execute(
        select(Device).where(Device.user_id == user.id).order_by(Device.last_seen.desc())
    )
    device = dev_result.scalar_one_or_none()
    hw_id = device.hardware_id if device else ""

    order_data = await razorpay_request("POST", "/orders", {
        "amount": amount,
        "currency": currency,
        "receipt": f"orieon_{user_id[:8]}_{plan_key}",
        "notes": {"user_id": user_id, "plan": plan_key, "user_email": user.email},
    })

    payment = Payment(
        user_id=user.id, user_email=user.email, hardware_id=hw_id,
        razorpay_order_id=order_data["id"],
        plan=plan_key, amount=amount, currency=currency,
        status="created", ip_address=ip,
        payment_provider="razorpay",
        buyer_name=user.name or "",
        buyer_country=geo.get("country_code", ""),
        buyer_city=geo.get("city", ""),
    )
    db.add(payment)
    await db.commit()

    return {"order_id": order_data["id"], "amount": amount, "currency": currency}


@router.post("/verify")
async def verify_payment(body: VerifyPaymentRequest, db: AsyncSession = Depends(get_db)):
    """Verify Razorpay payment signature and activate license."""
    if not verify_razorpay_signature(body.razorpay_order_id, body.razorpay_payment_id, body.razorpay_signature):
        raise HTTPException(400, "Invalid payment signature")

    existing = await db.execute(
        select(Payment)
        .where(Payment.razorpay_payment_id == body.razorpay_payment_id)
        .with_for_update()  # Row-level lock — blocks concurrent verify for same payment_id
    )
    if existing.scalars().first():
        raise HTTPException(409, "This payment has already been processed")

    order = await razorpay_request("GET", f"/orders/{body.razorpay_order_id}")
    plan_key = order.get("notes", {}).get("plan", "premium_yearly")
    order_user_id = order.get("notes", {}).get("user_id", "")

    if not order_user_id or body.user_id != order_user_id:
        raise HTTPException(403, "User ID does not match the payment order")

    # Fetch card/method details from Razorpay payment entity
    rp_payment = {}
    try:
        rp_payment = await razorpay_request("GET", f"/payments/{body.razorpay_payment_id}")
    except Exception:
        pass

    method = rp_payment.get("method", "")
    card_info = rp_payment.get("card", {}) or {}
    card_brand = card_info.get("network", "").lower()
    card_last4 = card_info.get("last4", "")
    card_country = card_info.get("issuer_country", "")

    plan = await get_plan(db, plan_key)
    if not plan:
        raise HTTPException(400, f"Unknown plan: {plan_key}")
    if plan["tier"] not in ("free_trial", "premium"):
        raise HTTPException(400, f"Invalid plan tier: {plan['tier']}")

    user = await db.get(User, body.user_id)
    if not user:
        raise HTTPException(404, "User not found")

    code_str, lic, inv_no, expires_at = await _activate_license(
        db, user, plan, plan_key, body.razorpay_payment_id, "razorpay"
    )

    pay_result = await db.execute(
        select(Payment).where(Payment.razorpay_order_id == body.razorpay_order_id)
    )
    pay_record = pay_result.scalars().first()
    if pay_record:
        pay_record.razorpay_payment_id = body.razorpay_payment_id
        pay_record.status = "captured"
        pay_record.activation_code = code_str
        pay_record.license_id = lic.id
        pay_record.captured_at = datetime.now(timezone.utc)
        pay_record.invoice_number = inv_no
        pay_record.payment_method = method
        pay_record.card_brand = card_brand
        pay_record.card_last4 = card_last4
        pay_record.card_country = card_country

    try:
        await db.commit()
        _notify_payment(str(user.id), {
            "has_license": True, "tier": plan["tier"],
            "license_key": lic.license_key,
            "issued_at": lic.issued_at.isoformat() if lic.issued_at else None,
            "expires_at": expires_at.isoformat(),
        })
    except Exception as e:
        await db.rollback()
        logger.error(f"verify_payment DB commit failed | user={user.email} | payment={body.razorpay_payment_id} | {e}")
        raise HTTPException(500, f"Activation failed. Contact support with payment ID: {body.razorpay_payment_id}")

    method_display = ""
    if card_brand and card_last4:
        method_display = f"{card_brand.title()} •••• {card_last4}"
    elif method:
        method_display = method.upper()

    amount_display = _format_amount_display(plan["amount"], plan["currency"])

    asyncio.create_task(send_license_key_email(
        user.email, plan["tier"], expires_at.isoformat(),
        payment_id=body.razorpay_payment_id, plan_name=plan.get("description", ""),
        amount=amount_display, name=user.name or "", invoice_number=inv_no,
        payment_method=method_display, payment_provider="razorpay",
        buyer_country=card_country or (pay_record.buyer_country if pay_record else ""),
    ))

    from ..discord import alert_new_payment, alert_license_activated
    alert_new_payment(str(user.id), plan["tier"], amount_display)
    alert_license_activated(str(user.id), plan["tier"])

    return {
        "success": True, "activation_code": code_str,
        "license_key": lic.license_key, "tier": plan["tier"],
        "expires_at": expires_at.isoformat(), "days_granted": plan["duration_days"],
        "razorpay_payment_id": body.razorpay_payment_id,
    }


# ── Razorpay webhook ───────────────────────────────────────────────────────────

@router.post("/webhook")
async def razorpay_webhook(request: Request, db: AsyncSession = Depends(get_db)):
    body = await request.body()
    sig = request.headers.get("x-razorpay-signature", "")
    if not verify_razorpay_webhook(body, sig):
        raise HTTPException(400, "Invalid webhook signature")

    payload = json.loads(body)
    event = payload.get("event", "")

    if event == "payment.captured":
        payment_entity = payload.get("payload", {}).get("payment", {}).get("entity", {})
        order_id = payment_entity.get("order_id", "")
        payment_id = payment_entity.get("id", "")
        notes = payment_entity.get("notes", {})
        user_id = notes.get("user_id", "")
        plan_key = notes.get("plan", "premium_yearly")

        if payment_entity.get("status") != "captured" or not user_id:
            return {"ok": True, "skipped": "status or user_id missing"}

        existing = await db.execute(
            select(ActivationCode).where(ActivationCode.payment_id == payment_id)
        )
        if existing.scalar_one_or_none():
            return {"ok": True, "skipped": "already processed"}

        plan = await get_plan(db, plan_key)
        if not plan or plan["tier"] not in ("free_trial", "premium"):
            return {"ok": True, "skipped": f"unknown/invalid plan: {plan_key}"}

        user = await db.get(User, user_id)
        if not user:
            return {"ok": True, "skipped": "user not found"}

        method = payment_entity.get("method", "")
        card_info = payment_entity.get("card", {}) or {}

        code_str, lic, inv_no, expires_at = await _activate_license(
            db, user, plan, plan_key, payment_id, "razorpay"
        )

        pay_result = await db.execute(
            select(Payment).where(Payment.razorpay_order_id == order_id)
        )
        pay_record = pay_result.scalars().first()
        if pay_record:
            pay_record.razorpay_payment_id = payment_id
            pay_record.status = "captured"
            pay_record.activation_code = code_str
            pay_record.license_id = lic.id
            pay_record.captured_at = datetime.now(timezone.utc)
            pay_record.invoice_number = inv_no
            pay_record.payment_method = method
            pay_record.card_brand = card_info.get("network", "").lower()
            pay_record.card_last4 = card_info.get("last4", "")
            pay_record.card_country = card_info.get("issuer_country", "")
        else:
            pay_record = Payment(
                user_id=user.id, user_email=user.email, hardware_id="",
                razorpay_order_id=order_id, razorpay_payment_id=payment_id,
                plan=plan_key, amount=plan["amount"], currency=plan["currency"],
                status="captured", activation_code=code_str, license_id=lic.id,
                captured_at=datetime.now(timezone.utc), invoice_number=inv_no,
                payment_provider="razorpay", payment_method=method,
                card_brand=card_info.get("network", "").lower(),
                card_last4=card_info.get("last4", ""),
                card_country=card_info.get("issuer_country", ""),
                buyer_name=user.name or "",
            )
            db.add(pay_record)

        try:
            await db.commit()
            _notify_payment(str(user.id), {
                "has_license": True, "tier": plan["tier"],
                "license_key": lic.license_key,
                "issued_at": lic.issued_at.isoformat() if lic.issued_at else None,
                "expires_at": expires_at.isoformat(),
            })
        except Exception as e:
            await db.rollback()
            logger.error(f"webhook commit failed | {e}")
            return {"ok": False, "error": "db_commit_failed"}

        amount_display = _format_amount_display(plan["amount"], plan["currency"])
        card_brand_s = card_info.get("network", "").title()
        card_last4_s = card_info.get("last4", "")
        method_display = f"{card_brand_s} •••• {card_last4_s}" if card_last4_s else method.upper()

        asyncio.create_task(send_license_key_email(
            user.email, plan["tier"], expires_at.isoformat(),
            payment_id=payment_id, plan_name=plan.get("description", ""),
            amount=amount_display, name=user.name or "", invoice_number=inv_no,
            payment_method=method_display, payment_provider="razorpay",
        ))

        from ..discord import alert_new_payment, alert_license_activated
        alert_new_payment(str(user.id), plan["tier"], amount_display)
        alert_license_activated(str(user.id), plan["tier"])

    elif event == "payment.failed":
        failed = payload.get("payload", {}).get("payment", {}).get("entity", {})
        failed_order_id = failed.get("order_id", "")
        if failed_order_id:
            pay_result = await db.execute(
                select(Payment).where(Payment.razorpay_order_id == failed_order_id)
            )
            pay_record = pay_result.scalar_one_or_none()
            if pay_record:
                pay_record.status = "failed"
                pay_record.razorpay_payment_id = failed.get("id", "")
                await db.commit()

    return {"ok": True}


# ── Paddle: create checkout ───────────────────────────────────────────────────

@router.post("/paddle/create-checkout")
async def paddle_create_checkout(request: Request, db: AsyncSession = Depends(get_db)):
    """Create a Paddle checkout URL for non-India users."""
    if settings.MAINTENANCE_MODE:
        raise HTTPException(status_code=503, detail="Payments are temporarily unavailable. Please try again shortly.")
    if not settings.ENABLE_PADDLE:
        raise HTTPException(status_code=503, detail="International payments are temporarily unavailable.")
    body = await request.json()
    user_id = body.get("user_id", "")
    plan_key = body.get("plan", "")

    if not user_id or not plan_key:
        raise HTTPException(400, "Missing user_id or plan")
    # plan_key IS the Paddle price ID for this path (international plans
    # live in Paddle's own catalog, not the India-only `plans` DB table).
    paddle_plan = await get_paddle_plan(plan_key)
    if paddle_plan is None:
        raise HTTPException(400, f"Invalid plan: {plan_key!r}")

    import uuid as _uuid
    try:
        _uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(400, "Invalid user_id format")

    recent_token = await db.execute(
        select(CheckoutToken).where(
            CheckoutToken.user_id == user_id,
            CheckoutToken.used == True,
            CheckoutToken.created_at > datetime.now(timezone.utc) - timedelta(minutes=10),
        )
    )
    if not recent_token.scalars().first():
        raise HTTPException(403, "No valid checkout session")

    user = await db.get(User, user_id)
    if not user:
        raise HTTPException(404, "User not found")

    # Prevent double-paying: block if the user already holds an active premium
    # license (same guard as the Razorpay path).
    active_lic_result = await db.execute(
        select(License)
        .where(
            License.user_id == user.id,
            License.is_revoked == False,
            License.tier == "premium",
            License.expires_at > datetime.now(timezone.utc),
        )
        .order_by(License.expires_at.desc())
    )
    active_lic = active_lic_result.scalars().first()
    if active_lic:
        days_left = (active_lic.expires_at - datetime.now(timezone.utc)).days
        raise HTTPException(
            409,
            detail=f"You already have an active Premium subscription ({days_left} days remaining). "
                   f"A new payment is not needed.",
        )

    ip = _get_client_ip(request)
    geo = await _resolve_geo(request)
    if geo.get("country_code", "").upper() == "IN" and not geo.get("is_vpn", False):
        raise HTTPException(400, "Paddle is not the payment provider for your region")

    # plan_key is the Paddle price ID itself — no separate mapping needed,
    # Paddle's catalog is the single source of truth for international plans.
    price_id = plan_key
    amount = paddle_plan["amount"]

    checkout_data = await paddle_request("POST", "/transactions", {
        "items": [{"price_id": price_id, "quantity": 1}],
        "customer": {"email": user.email},
        "custom_data": {"user_id": user_id, "plan": plan_key},
        "checkout": {"url": "https://orieon.in/payment-success"},
    })

    logger.info(f"Paddle transaction response: {checkout_data}")
    checkout_url = checkout_data["data"]["checkout"]["url"]

    dev_result = await db.execute(
        select(Device).where(Device.user_id == user.id).order_by(Device.last_seen.desc())
    )
    device = dev_result.scalar_one_or_none()
    hw_id = device.hardware_id if device else ""

    txn_id = checkout_data["data"]["id"]
    payment = Payment(
        user_id=user.id, user_email=user.email, hardware_id=hw_id,
        paddle_transaction_id=txn_id,
        paddle_price_id=price_id,
        plan=plan_key, amount=amount, currency=paddle_plan["currency"],
        status="created", ip_address=ip,
        payment_provider="paddle",
        buyer_name=user.name or "",
        buyer_country=geo.get("country_code", ""),
        buyer_city=geo.get("city", ""),
    )
    db.add(payment)
    await db.commit()

    return {"url": checkout_url, "transaction_id": txn_id}


@router.get("/paddle/latest-pending")
async def paddle_latest_pending(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return the transaction_id of the user's most recent pending Paddle payment (created in last 30min)."""
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=30)
    result = await db.execute(
        select(Payment).where(
            Payment.user_id == current_user.id,
            Payment.payment_provider == "paddle",
            Payment.status == "created",
            Payment.created_at >= cutoff,
        ).order_by(Payment.created_at.desc())
    )
    pay = result.scalars().first()
    if not pay or not pay.paddle_transaction_id:
        return {"transaction_id": None}
    return {"transaction_id": pay.paddle_transaction_id}


@router.post("/paddle/verify-transaction")
async def paddle_verify_transaction(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Poll Paddle directly to check if a transaction completed — fallback if webhook fails."""
    body = await request.json()
    txn_id = body.get("transaction_id", "").strip()
    if not txn_id:
        raise HTTPException(400, "Missing transaction_id")

    # Already processed via webhook? Use row lock to prevent race condition
    existing = await db.execute(
        select(ActivationCode).where(ActivationCode.payment_id == txn_id).with_for_update()
    )
    if existing.scalar_one_or_none():
        lic_result = await db.execute(
            select(License)
            .where(License.user_id == current_user.id, License.is_revoked == False)
            .order_by(License.issued_at.desc())
        )
        lic = lic_result.scalars().first()
        if lic:
            return {
                "status": "already_activated",
                "has_license": True,
                "tier": lic.tier,
                "license_key": lic.license_key,
                "expires_at": lic.expires_at.isoformat(),
            }

    # Fetch from Paddle API
    try:
        paddle_resp = await paddle_request("GET", f"/transactions/{txn_id}")
    except HTTPException:
        raise HTTPException(502, "Could not reach payment gateway")

    data = paddle_resp.get("data", {})
    status = data.get("status", "")

    if status != "completed":
        return {"status": status, "has_license": False}

    # Verify this transaction belongs to this user
    custom_data = data.get("custom_data") or {}
    txn_user_id = custom_data.get("user_id", "")
    if txn_user_id != str(current_user.id):
        raise HTTPException(403, "Transaction does not belong to this user")

    plan_key = custom_data.get("plan", "premium_yearly")
    plan = await get_plan(db, plan_key)
    if not plan or plan["tier"] not in ("free_trial", "premium"):
        raise HTTPException(400, f"Unknown plan: {plan_key}")

    code_str, lic, inv_no, expires_at = await _activate_license(
        db, current_user, plan, plan_key, txn_id, "paddle"
    )
    paddle_invoice_number = data.get("invoice_number", "")
    if paddle_invoice_number:
        inv_no = paddle_invoice_number

    paddle_customer_id = data.get("customer_id", "")
    items = data.get("items", [])
    price_id = items[0].get("price", {}).get("id", "") if items else ""
    currency = data.get("currency_code", "USD")
    total = data.get("details", {}).get("totals", {}).get("total", "0")
    try:
        amount_cents = int(float(total) * 100) if "." in str(total) else int(total)
    except Exception:
        amount_cents = 0

    pay_result = await db.execute(
        select(Payment).where(Payment.user_id == current_user.id, Payment.status == "created")
        .order_by(Payment.created_at.desc())
    )
    pay_record = pay_result.scalars().first()

    if pay_record:
        pay_record.paddle_transaction_id = txn_id
        pay_record.paddle_customer_id = paddle_customer_id
        pay_record.paddle_price_id = price_id
        pay_record.status = "captured"
        pay_record.activation_code = code_str
        pay_record.license_id = lic.id
        pay_record.captured_at = datetime.now(timezone.utc)
        pay_record.invoice_number = inv_no
        pay_record.payment_method = "card"
    else:
        pay_record = Payment(
            user_id=current_user.id, user_email=current_user.email, hardware_id="",
            paddle_transaction_id=txn_id,
            paddle_customer_id=paddle_customer_id,
            paddle_price_id=price_id,
            plan=plan_key, amount=amount_cents, currency=currency,
            status="captured", activation_code=code_str, license_id=lic.id,
            captured_at=datetime.now(timezone.utc), invoice_number=inv_no,
            payment_provider="paddle", payment_method="card",
            buyer_name=current_user.name or "",
        )
        db.add(pay_record)

    try:
        await db.commit()
        _notify_payment(str(current_user.id), {
            "has_license": True, "tier": plan["tier"],
            "license_key": lic.license_key,
            "issued_at": lic.issued_at.isoformat() if lic.issued_at else None,
            "expires_at": expires_at.isoformat(),
        })
    except Exception as e:
        await db.rollback()
        logger.error(f"paddle verify-transaction commit failed | {e}")
        raise HTTPException(500, "Failed to activate license")

    amount_display = _format_amount_display(amount_cents, currency)
    asyncio.create_task(send_license_key_email(
        current_user.email, plan["tier"], expires_at.isoformat(),
        payment_id=txn_id, plan_name=plan.get("description", ""),
        amount=amount_display, name=current_user.name or "", invoice_number=inv_no,
        payment_method="Card", payment_provider="paddle",
        buyer_country=pay_record.buyer_country if pay_record else "",
    ))

    from ..discord import alert_new_payment, alert_license_activated
    alert_new_payment(str(current_user.id), plan["tier"], amount_display)
    alert_license_activated(str(current_user.id), plan["tier"])

    return {
        "status": "activated",
        "has_license": True,
        "tier": plan["tier"],
        "license_key": lic.license_key,
        "expires_at": expires_at.isoformat(),
    }


@router.post("/paddle/webhook")
async def paddle_webhook(request: Request, db: AsyncSession = Depends(get_db)):
    """Handle Paddle webhook — transaction.completed event."""
    body = await request.body()
    sig = request.headers.get("paddle-signature", "")
    event = verify_paddle_webhook(body, sig)

    event_type = event.get("event_type", "")

    if event_type == "transaction.completed":
        data = event.get("data", {})
        paddle_txn_id = data.get("id", "")
        custom_data = data.get("custom_data") or {}
        user_id = custom_data.get("user_id", "")
        plan_key = custom_data.get("plan", "premium_yearly")

        if not user_id:
            return {"ok": True, "skipped": "no user_id in custom_data"}

        # idempotency
        existing = await db.execute(
            select(ActivationCode).where(ActivationCode.payment_id == paddle_txn_id)
        )
        if existing.scalar_one_or_none():
            return {"ok": True, "skipped": "already processed"}

        plan = await get_plan(db, plan_key)
        if not plan or plan["tier"] not in ("free_trial", "premium"):
            return {"ok": True, "skipped": f"unknown plan: {plan_key}"}

        user = await db.get(User, user_id)
        if not user:
            return {"ok": True, "skipped": "user not found"}

        paddle_customer_id = data.get("customer_id", "")
        paddle_invoice_number = data.get("invoice_number", "")
        items = data.get("items", [])
        price_id = items[0].get("price", {}).get("id", "") if items else ""
        currency = data.get("currency_code", "USD")
        total = data.get("details", {}).get("totals", {}).get("total", "0")
        try:
            amount_cents = int(float(total) * 100) if "." in str(total) else int(total)
        except Exception:
            amount_cents = 0

        code_str, lic, inv_no, expires_at = await _activate_license(
            db, user, plan, plan_key, paddle_txn_id, "paddle"
        )
        # Use Paddle's real invoice number if available
        if paddle_invoice_number:
            inv_no = paddle_invoice_number

        pay_result = await db.execute(
            select(Payment).where(Payment.paddle_transaction_id == paddle_txn_id)
        )
        pay_record = pay_result.scalars().first()

        if pay_record:
            pay_record.paddle_transaction_id = paddle_txn_id
            pay_record.paddle_customer_id = paddle_customer_id
            pay_record.paddle_price_id = price_id
            pay_record.status = "captured"
            pay_record.activation_code = code_str
            pay_record.license_id = lic.id
            pay_record.captured_at = datetime.now(timezone.utc)
            pay_record.invoice_number = inv_no
            pay_record.payment_method = "card"
        else:
            pay_record = Payment(
                user_id=user.id, user_email=user.email, hardware_id="",
                paddle_transaction_id=paddle_txn_id,
                paddle_customer_id=paddle_customer_id,
                paddle_price_id=price_id,
                plan=plan_key, amount=amount_cents, currency=currency,
                status="captured", activation_code=code_str, license_id=lic.id,
                captured_at=datetime.now(timezone.utc), invoice_number=inv_no,
                payment_provider="paddle", payment_method="card",
                buyer_name=user.name or "",
            )
            db.add(pay_record)

        try:
            await db.commit()
            _notify_payment(str(user.id), {
                "has_license": True, "tier": plan["tier"],
                "license_key": lic.license_key,
                "issued_at": lic.issued_at.isoformat() if lic.issued_at else None,
                "expires_at": expires_at.isoformat(),
            })
        except Exception as e:
            await db.rollback()
            logger.error(f"paddle webhook commit failed | {e}")
            return {"ok": False, "error": "db_commit_failed"}

        amount_display = _format_amount_display(amount_cents, currency)

        asyncio.create_task(send_license_key_email(
            user.email, plan["tier"], expires_at.isoformat(),
            payment_id=paddle_txn_id, plan_name=plan.get("description", ""),
            amount=amount_display, name=user.name or "", invoice_number=inv_no,
            payment_method="Card", payment_provider="paddle",
            buyer_country=pay_record.buyer_country if pay_record else "",
        ))

        from ..discord import alert_new_payment, alert_license_activated
        alert_new_payment(str(user.id), plan["tier"], amount_display)
        alert_license_activated(str(user.id), plan["tier"])

    elif event_type == "transaction.payment_failed":
        data = event.get("data", {})
        paddle_txn_id = data.get("id", "")
        if paddle_txn_id:
            pay_result = await db.execute(
                select(Payment).where(Payment.paddle_transaction_id == paddle_txn_id)
            )
            pay_record = pay_result.scalar_one_or_none()
            if pay_record:
                pay_record.status = "failed"
                await db.commit()

    return {"ok": True}


@router.get("/paddle/success", response_class=HTMLResponse)
async def paddle_success():
    return HTMLResponse("""<!DOCTYPE html><html><head><meta charset="UTF-8">
<title>Payment successful — Orieon</title>
<style>body{margin:0;background:#0b0b0d;color:#e8e8e8;font-family:-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;}</style>
</head><body>
<div style="text-align:center;max-width:360px;padding:24px;">
  <div style="width:64px;height:64px;background:rgba(74,222,128,.12);border-radius:50%;display:flex;align-items:center;justify-content:center;margin:0 auto 16px;">
    <svg width="32" height="32" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="11" stroke="#4ade80" stroke-width="1.5"/><path d="M7 12.5l3.5 3.5 6.5-7" stroke="#4ade80" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
  </div>
  <h1 style="margin:0 0 8px;font-size:20px;font-weight:700;">Payment successful!</h1>
  <p style="color:#666;font-size:13px;line-height:1.7;">Your Orieon Premium subscription is now active.<br>Return to the app — your license will load automatically.</p>
  <p style="color:#444;font-size:11px;margin-top:20px;">You can close this tab.</p>
</div>
</body></html>""")


# ── License status + SSE stream ────────────────────────────────────────────────

@router.get("/license-status")
async def check_license_status(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(
        select(License)
        .where(License.user_id == current_user.id, License.is_revoked == False)
        .order_by(License.issued_at.desc())
    )
    lic = result.scalars().first()
    if not lic or lic.expires_at < datetime.now(timezone.utc):
        return {"has_license": False, "tier": "free"}
    return {
        "has_license": True, "tier": lic.tier,
        "license_key": lic.license_key, "hardware_id": lic.hardware_id,
        "issued_at": lic.issued_at.isoformat() if lic.issued_at else None,
        "expires_at": lic.expires_at.isoformat(),
        "days_remaining": max(0, (lic.expires_at - datetime.now(timezone.utc)).days),
    }


@router.get("/payment-stream")
async def payment_stream(request: Request, token: str = "", db: AsyncSession = Depends(get_db)):
    from ..license_utils import verify_session_token
    if not token:
        raise HTTPException(401, "Missing token")
    claims = verify_session_token(token)
    if not claims:
        raise HTTPException(401, "Invalid or expired token")
    current_user = await db.get(User, claims["sub"])
    if not current_user:
        raise HTTPException(404, "User not found")

    uid = str(current_user.id)
    q: asyncio.Queue = asyncio.Queue(maxsize=1)
    _payment_queues[uid] = q

    async def event_stream():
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
            _payment_queues.pop(uid, None)

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# ── Checkout page (served to browser) ─────────────────────────────────────────

@router.get("/checkout", response_class=HTMLResponse)
async def checkout_page(token: str = "", plan: str = ""):
    if not token:
        return HTMLResponse("<h1>Missing token</h1>", status_code=400)
    if not re.match(r'^[A-Za-z0-9_\-]+$', token):
        return HTMLResponse("<h1>Invalid token</h1>", status_code=400)
    if plan and not re.match(r'^[A-Za-z0-9_\-]+$', plan):
        plan = ""

    return HTMLResponse(f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Orieon Checkout</title>
<style>
  *{{margin:0;padding:0;box-sizing:border-box;}}
  body{{font-family:-apple-system,BlinkMacSystemFont,'Inter','Segoe UI',sans-serif;background:#0b0b0d;color:#e8e8e8;min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:flex-start;padding:48px 20px 60px;}}
  .logo-wrap{{display:flex;flex-direction:column;align-items:center;gap:8px;margin-bottom:6px;}}
  .logo-name{{font-size:22px;font-weight:400;color:#fff;letter-spacing:-.3px;}}
  .logo-sub{{font-size:13px;color:#555;margin-top:2px;}}
  .header{{text-align:center;margin-bottom:28px;}}
  .card{{width:100%;max-width:500px;background:#131315;border:1px solid #252528;border-radius:16px;overflow:hidden;}}
  #checkout-inner{{padding:26px 26px 0;}}
  .plan-switcher{{display:flex;gap:8px;margin-bottom:20px;}}
  .plan-tab{{flex:1;padding:10px 8px;border-radius:10px;border:1px solid #252528;background:#0d0d0f;color:#666;font-size:13px;font-weight:500;cursor:pointer;text-align:center;transition:all .15s;position:relative;}}
  .plan-tab:hover{{border-color:#3a3a3e;color:#aaa;}}
  .plan-tab.active{{border-color:#FF5C1A55;background:#1a1008;color:#e8e8e8;}}
  .plan-tab .tab-name{{font-weight:600;margin-bottom:1px;}}
  .plan-tab .tab-price{{font-size:15px;font-weight:700;color:#fff;}}
  .plan-tab .tab-sub{{font-size:10px;color:#555;margin-top:1px;}}
  .plan-tab.active .tab-sub{{color:#888;}}
  .plan-badge{{position:absolute;top:-8px;left:50%;transform:translateX(-50%);background:#FF5C1A;color:#fff;font-size:9px;font-weight:700;padding:2px 7px;border-radius:20px;white-space:nowrap;}}
  .strike{{text-decoration:line-through;color:#555;font-size:12px;margin-left:6px;}}
  .savings{{display:inline-block;background:rgba(74,222,128,.12);color:#4ade80;font-size:10px;font-weight:700;padding:2px 8px;border-radius:20px;margin-left:6px;}}
  .plan-name{{font-size:16px;font-weight:600;color:#e8e8e8;margin-bottom:8px;}}
  .plan-price-row{{display:flex;align-items:baseline;gap:6px;margin-bottom:4px;flex-wrap:wrap;}}
  .plan-price{{font-size:36px;font-weight:700;color:#fff;letter-spacing:-1px;}}
  .plan-period{{font-size:14px;color:#555;}}
  .plan-desc{{font-size:12px;color:#555;margin-bottom:20px;}}
  .pay-btn{{display:block;width:100%;padding:15px;border:none;border-radius:10px;background:linear-gradient(135deg,#FF6B2B,#FF4500);color:#fff;font-size:15px;font-weight:700;cursor:pointer;letter-spacing:.2px;transition:filter .15s,transform .1s;margin-bottom:18px;}}
  .pay-btn:hover{{filter:brightness(1.1);}}
  .pay-btn:active{{transform:scale(.99);}}
  .pay-btn:disabled{{opacity:.45;cursor:not-allowed;filter:none;transform:none;}}
  .divider{{display:flex;align-items:center;gap:10px;margin-bottom:16px;font-size:12px;}}
  .divider::before,.divider::after{{content:'';flex:1;height:1px;background:#252528;}}
  .divider-text{{color:#555;white-space:nowrap;}}
  .security-row{{display:flex;align-items:center;justify-content:space-between;padding:14px 0;border-top:1px solid #1e1e21;}}
  .security-left{{display:flex;align-items:center;gap:10px;}}
  .shield{{width:34px;height:34px;background:#1a2e1a;border:1px solid #2a4a2a;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:15px;flex-shrink:0;}}
  .security-text{{font-size:12px;font-weight:500;color:#ccc;}}
  .security-sub{{font-size:10px;color:#555;margin-top:1px;}}
  .card-logos{{display:flex;align-items:center;gap:5px;}}
  .card-logo{{height:20px;padding:2px 6px;background:#1e1e21;border:1px solid #2a2a2e;border-radius:4px;font-size:9px;font-weight:700;display:flex;align-items:center;color:#aaa;}}
  .warnings{{border-top:1px solid #1e1e21;padding:14px 0 18px;display:flex;flex-direction:column;gap:10px;}}
  .warn-item{{display:flex;align-items:flex-start;gap:8px;}}
  .warn-dot{{width:18px;height:18px;background:rgba(255,92,26,.12);border:1px solid rgba(255,92,26,.25);border-radius:50%;display:flex;align-items:center;justify-content:center;flex-shrink:0;font-size:10px;color:#FF5C1A;font-weight:700;}}
  .warn-text{{font-size:11px;color:#666;line-height:1.6;}}
  .vpn-notice{{background:#1a1a0a;border:1px solid #3a3a1a;border-radius:8px;padding:10px 14px;margin-bottom:16px;font-size:11px;color:#888;line-height:1.6;}}
  .state{{text-align:center;padding:60px 20px;max-width:380px;}}
  .state-icon{{margin-bottom:14px;display:flex;justify-content:center;}}
  .state-title{{font-size:17px;font-weight:600;color:#e8e8e8;margin-bottom:6px;}}
  .state-sub{{font-size:12px;color:#555;line-height:1.7;}}
  .spinner{{display:inline-block;width:16px;height:16px;border:2px solid rgba(255,255,255,.15);border-top-color:#fff;border-radius:50%;animation:spin .7s linear infinite;vertical-align:middle;margin-right:6px;}}
  @keyframes spin{{to{{transform:rotate(360deg);}}}}
  .timer-bar{{position:fixed;top:16px;right:20px;display:none;align-items:center;gap:6px;font-size:12px;color:#555;background:#131315;border:1px solid #252528;border-radius:20px;padding:5px 12px;z-index:99999;}}
  .timer-val{{font-variant-numeric:tabular-nums;font-weight:700;color:#FF5C1A;transition:color .3s;}}
  .timer-dot{{width:6px;height:6px;border-radius:50%;background:#FF5C1A;transition:background .3s;}}
  .timer-dot.warn{{animation:pulse 1s ease-in-out infinite;}}
  @keyframes pulse{{0%,100%{{opacity:1;}}50%{{opacity:.3;}}}}
  .toast-warn{{position:fixed;bottom:24px;left:50%;transform:translateX(-50%) translateY(80px);opacity:0;transition:transform .35s cubic-bezier(.25,.46,.45,.94),opacity .35s;background:#1a1008;border:1px solid #FF5C1A;border-radius:14px;padding:14px 20px;display:flex;align-items:center;gap:12px;z-index:99999;min-width:280px;box-shadow:0 8px 32px rgba(0,0,0,.6);}}
  .toast-warn.show{{transform:translateX(-50%) translateY(0);opacity:1;}}
  .toast-warn-icon{{font-size:20px;flex-shrink:0;}}
  .toast-warn-text{{font-size:13px;color:#e8e8e8;line-height:1.5;}}
  .toast-warn-text strong{{color:#FF5C1A;}}
</style>
</head>
<body>
<div class="timer-bar" id="timerBar">
  <div class="timer-dot" id="timerDot"></div>
  <span style="color:#666;">Link expires in</span>
  <span class="timer-val" id="timerVal">15:00</span>
</div>
<div class="toast-warn" id="toastWarn">
  <div class="toast-warn-icon">⏳</div>
  <div class="toast-warn-text"><strong>5 minutes left</strong> to complete your payment.<br>The page will reload after that.</div>
</div>
<div id="app">
  <div class="state"><div><span class="spinner"></span></div><div class="state-sub" style="margin-top:10px;color:#555;">Loading...</div></div>
</div>
<script>
const TOKEN = "{token}";
const PRESELECTED_PLAN = "{plan}";
const API = window.location.origin;
let userData = null;
let selectedPlan = null;
let _timerInterval = null;

let _warnShown = false;

function showToastWarn() {{
  if (_warnShown) return;
  _warnShown = true;
  const t = document.getElementById('toastWarn');
  if (!t) return;
  t.classList.add('show');
  setTimeout(() => {{ t.classList.remove('show'); }}, 8000);
}}

function startTimer(seconds) {{
  const bar = document.getElementById('timerBar');
  const val = document.getElementById('timerVal');
  const dot = document.getElementById('timerDot');
  if (!bar || !val) return;
  bar.style.display = 'flex';
  let remaining = seconds;
  function tick() {{
    const m = Math.floor(remaining / 60);
    const s = remaining % 60;
    val.textContent = m + ':' + String(s).padStart(2, '0');
    if (remaining <= 300) showToastWarn();
    if (remaining <= 60) {{
      val.classList.add('warn');
      dot.classList.add('warn');
    }}
    if (remaining <= 0) {{
      clearInterval(_timerInterval);
      bar.style.display = 'none';
      showState('⏱', 'Session expired', 'Your checkout session has timed out.<br><br><button onclick="window.location.reload()" style="margin-top:4px;padding:10px 24px;background:#FF5C1A;color:#fff;border:none;border-radius:10px;font-size:13px;font-weight:700;cursor:pointer;">Start Again</button><br><small style="color:#444;font-size:11px;margin-top:10px;display:block;">Already paid? Restart the Orieon app — your license loads automatically.</small>');
      return;
    }}
    remaining--;
  }}
  tick();
  _timerInterval = setInterval(tick, 1000);
}}

function stopTimer() {{
  if (_timerInterval) {{ clearInterval(_timerInterval); _timerInterval = null; }}
  const bar = document.getElementById('timerBar');
  if (bar) bar.style.display = 'none';
}}

async function init() {{
  try {{
    const res = await fetch(API + '/api/payment/exchange-token', {{
      method: 'POST', headers: {{'Content-Type':'application/json'}},
      body: JSON.stringify({{token: TOKEN}}),
    }});
    if (!res.ok) {{
      const err = await res.json().catch(() => ({{}}));
      const detail = (err.detail || '').toLowerCase();
      showState(
        detail.includes('used') ? '✓' : '⚠',
        detail.includes('used') ? 'Link already used' : detail.includes('expired') ? 'Link expired' : 'Something went wrong',
        detail.includes('used')
          ? "This checkout link has already been used. If you completed payment, return to the Orieon app — your subscription activates automatically.<br><br>If not, click <b>Upgrade to Pro</b> in the app again."
          : detail.includes('expired') ? 'This link expired (valid 5 min). Go back to the app and click Upgrade again.' : (err.detail || 'Invalid link.')
      );
      return;
    }}
    userData = await res.json();
    // Load Razorpay SDK now that we know the provider
    if (userData.provider === 'razorpay') {{
      await new Promise((resolve) => loadRazorpayIfNeeded('razorpay', resolve));
    }}
    if (userData.already_subscribed) {{
      stopTimer();
      const name = userData.name || userData.email.split('@')[0];
      const expiry = userData.expires_at ? new Date(userData.expires_at).toLocaleDateString('en-GB', {{day:'2-digit',month:'short',year:'numeric'}}) : '';
      const daysLeft = userData.expires_at ? Math.max(0, Math.ceil((new Date(userData.expires_at) - new Date()) / 86400000)) : 0;
      const tierLabel = userData.tier === 'premium' ? 'Premium' : userData.tier === 'enterprise' ? 'Enterprise' : 'Free Trial';
      document.getElementById('app').innerHTML = `
        <div style="text-align:center;padding:60px 24px;max-width:480px;width:100%;">
          <div style="position:relative;width:72px;height:72px;margin:0 auto 20px;">
            <div style="width:72px;height:72px;border-radius:50%;border:2px solid rgba(255,92,26,0.4);display:flex;align-items:center;justify-content:center;background:rgba(255,92,26,0.08);">
              <svg width="32" height="32" viewBox="0 0 24 24" fill="none"><path d="M20 6L9 17l-5-5" stroke="#FF5C1A" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/></svg>
            </div>
            <div style="position:absolute;top:-4px;right:-4px;width:10px;height:10px;background:#FF5C1A;border-radius:50%;opacity:0.6;"></div>
            <div style="position:absolute;bottom:-2px;left:-6px;width:6px;height:6px;background:#FF5C1A;border-radius:50%;opacity:0.4;"></div>
          </div>
          <h1 style="margin:0 0 8px;font-size:22px;font-weight:700;color:#fff;">Already subscribed!</h1>
          <p style="margin:0 0 24px;font-size:13px;color:#666;line-height:1.7;">
            Hi <strong style="color:#e8e8e8;">${{name}}</strong>, your subscription is active until <strong style="color:#FF5C1A;">${{expiry}}</strong>.
          </p>
          <div style="background:#111113;border:1px solid #252528;border-radius:14px;padding:20px;margin-bottom:16px;">
            <div style="display:flex;align-items:center;gap:14px;padding-bottom:16px;border-bottom:1px solid #1e1e21;margin-bottom:16px;">
              <div style="width:40px;height:40px;background:rgba(255,92,26,0.12);border-radius:50%;display:flex;align-items:center;justify-content:center;flex-shrink:0;">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none"><path d="M12 2l2.4 7.4H22l-6.2 4.5 2.4 7.4L12 17l-6.2 4.3 2.4-7.4L2 9.4h7.6z" fill="#FF5C1A"/></svg>
              </div>
              <div style="text-align:left;">
                <div style="font-size:15px;font-weight:700;color:#fff;">Orieon Premium</div>
                <div style="font-size:11px;margin-top:3px;display:flex;align-items:center;gap:6px;">
                  <span style="background:rgba(74,222,128,0.12);color:#4ade80;padding:2px 8px;border-radius:20px;font-weight:600;">● Active</span>
                  <span style="background:rgba(255,92,26,0.12);color:#FF5C1A;padding:2px 8px;border-radius:20px;font-weight:600;">${{tierLabel}}</span>
                </div>
              </div>
            </div>
            <div style="display:grid;grid-template-columns:${{userData.payment_method ? '1fr 1fr 1fr' : '1fr 1fr'}};gap:12px;">
              <div style="background:#0d0d0f;border:1px solid #1e1e21;border-radius:10px;padding:12px;text-align:center;">
                <div style="font-size:10px;color:#555;margin-bottom:6px;text-transform:uppercase;letter-spacing:.5px;">Renews on</div>
                <div style="font-size:13px;font-weight:700;color:#e8e8e8;">${{expiry}}</div>
              </div>
              <div style="background:#0d0d0f;border:1px solid #1e1e21;border-radius:10px;padding:12px;text-align:center;">
                <div style="font-size:10px;color:#555;margin-bottom:6px;text-transform:uppercase;letter-spacing:.5px;">Days left</div>
                <div style="font-size:13px;font-weight:700;color:#e8e8e8;">${{daysLeft}} days</div>
              </div>
              ${{userData.payment_method ? `
              <div style="background:#0d0d0f;border:1px solid #1e1e21;border-radius:10px;padding:12px;text-align:center;">
                <div style="font-size:10px;color:#555;margin-bottom:6px;text-transform:uppercase;letter-spacing:.5px;">Paid via</div>
                <div style="font-size:12px;font-weight:700;color:#e8e8e8;">${{userData.payment_method}}</div>
              </div>` : ''}}
            </div>
          </div>
          <p style="font-size:11px;color:#444;margin:0;">Close this tab and return to the Orieon app.</p>
        </div>`;
      return;
    }}
    startTimer(900);
    renderCheckout();
  }} catch(e) {{
    showState('⚠', 'Connection failed', 'Could not reach the server. Check your connection and try again.');
  }}
}}

function stateIconSvg(icon) {{
  // Map the legacy glyph args to clean inline SVGs (no emoji).
  if (icon === '✓' || icon === 'success') {{
    return '<svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="#22c55e" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><path d="M8 12l2.5 2.5L16 9"></path></svg>';
  }}
  // default: warning / error
  return '<svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="#f59e0b" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path><line x1="12" y1="9" x2="12" y2="13"></line><line x1="12" y1="17" x2="12.01" y2="17"></line></svg>';
}}

function showState(icon, title, sub) {{
  document.getElementById('app').innerHTML = `<div class="state"><div class="state-icon">${{stateIconSvg(icon)}}</div><div class="state-title">${{title}}</div><div class="state-sub">${{sub}}</div></div>`;
}}

function renderCheckout() {{
  const pre = PRESELECTED_PLAN && userData.plans.find(p => p.id === PRESELECTED_PLAN);
  const popular = userData.plans.find(p => p.popular);
  selectedPlan = pre || popular || userData.plans[0];
  if (!selectedPlan) {{ showState('⚠', 'No plans available', 'Please contact support.'); return; }}

  const name = userData.name || userData.email.split('@')[0];
  const isPaddle = userData.provider === 'paddle';
  const providerLabel = isPaddle ? 'Paddle' : 'Razorpay';
  const vpnNotice = userData.is_vpn
    ? `<div class="vpn-notice">⚡ VPN detected — showing USD pricing. Disable your VPN and reload for local pricing.</div>` : '';

  function fmtDuration(days) {{
    if (days >= 365) return (days/365) + ' year' + (days/365 !== 1 ? 's' : '');
    if (days >= 30)  return (days/30)  + ' month' + (days/30  !== 1 ? 's' : '');
    return days + ' days';
  }}

  function buildSwitcher() {{
    if (userData.plans.length <= 1) return '';
    return '<div class="plan-switcher">' + userData.plans.map(p => {{
      const isActive = p.id === selectedPlan.id;
      const badge = p.popular ? '<span class="plan-badge">POPULAR</span>' : '';
      const sub = isPaddle
        ? `<div class="tab-sub">${{fmtDuration(p.duration_days)}}</div>`
        : (p.yearly_savings ? `<div class="tab-sub">Save ${{p.yearly_savings}}</div>` : `<div class="tab-sub">${{fmtDuration(p.duration_days)}}</div>`);
      const priceDisplay = isPaddle ? p.name : p.price;
      return `<div class="plan-tab ${{isActive?'active':''}}" onclick="selectPlan('${{p.id}}')">${{badge}}<div class="tab-name">${{p.name}}</div><div class="tab-price">${{priceDisplay}}</div>${{sub}}</div>`;
    }}).join('') + '</div>';
  }}

  function renderCard() {{
    if (isPaddle) {{
      document.getElementById('checkout-inner').innerHTML = `
        ${{buildSwitcher()}}
        <div class="plan-name">Orieon Premium — ${{selectedPlan.name}}</div>
        <div class="plan-price-row">
          <div class="plan-price" style="font-size:22px;color:#aaa;">Pricing shown at checkout</div>
        </div>
        <div class="plan-desc">Exact price shown in your local currency at the next step.</div>
        <button class="pay-btn" id="payBtn" onclick="startPayment()">Continue to Payment →</button>
        <div class="divider"><span class="divider-text">Secured by Paddle</span></div>
        <div class="security-row">
          <div class="security-left">
            <div class="shield">✓</div>
            <div>
              <div class="security-text">Payment secured by Paddle</div>
              <div class="security-sub">Your card details are never stored on our servers.</div>
            </div>
          </div>
          <div class="card-logos">
            <div class="card-logo" style="color:#1a73e8;">VISA</div>
            <div class="card-logo" style="color:#eb001b;">MC</div>
          </div>
        </div>
        <div class="warnings">
          <div class="warn-item"><div class="warn-dot">!</div><div class="warn-text">Paddle is a certified Merchant of Record — your payment and tax compliance is handled automatically.</div></div>
          <div class="warn-item"><div class="warn-dot">!</div><div class="warn-text">Once payment is complete, the Orieon app will detect it automatically. You can close this tab.</div></div>
        </div>
      `;
      return;
    }}
    const strikeHtml = selectedPlan.yearly_strike
      ? `<span class="strike">${{selectedPlan.yearly_strike}}</span><span class="savings">2 months free</span>` : '';
    document.getElementById('checkout-inner').innerHTML = `
      ${{buildSwitcher()}}
      ${{vpnNotice}}
      <div class="plan-name">${{selectedPlan.name}}</div>
      <div class="plan-price-row">
        <div class="plan-price">${{selectedPlan.price}}</div>
        <div class="plan-period">/ ${{fmtDuration(selectedPlan.duration_days)}}</div>
        ${{strikeHtml}}
      </div>
      <div class="plan-desc">${{selectedPlan.description || 'Orieon Premium'}}</div>
      <button class="pay-btn" id="payBtn" onclick="startPayment()">Pay ${{selectedPlan.price}}</button>
      <div class="divider"><span class="divider-text">Secured by Razorpay</span></div>
      <div class="security-row">
        <div class="security-left">
          <div class="shield">✓</div>
          <div>
            <div class="security-text">Payment secured by Razorpay</div>
            <div class="security-sub">Your card details are never stored on our servers.</div>
          </div>
        </div>
        <div class="card-logos">
          <div class="card-logo" style="color:#1a73e8;">VISA</div>
          <div class="card-logo" style="color:#eb001b;">MC</div>
          <div class="card-logo">UPI</div>
        </div>
      </div>
      <div class="warnings">
        <div class="warn-item"><div class="warn-dot">!</div><div class="warn-text">Your payment is encrypted end-to-end via Razorpay. Card details are never stored on our servers.</div></div>
        <div class="warn-item"><div class="warn-dot">!</div><div class="warn-text">Once payment is complete, the Orieon app will detect it automatically. You can close this tab.</div></div>
      </div>
    `;
  }}

  window.selectPlan = function(planId) {{
    selectedPlan = userData.plans.find(p => p.id === planId) || selectedPlan;
    renderCard();
  }};

  document.getElementById('app').innerHTML = `
    <div class="header">
      <div class="logo-wrap">
        <img src="https://orieon.in/favicon.ico" alt="Orieon" width="64" height="64" style="border-radius:14px;display:block;">
        <div class="logo-name">Orieon</div>
      </div>
      <div class="logo-sub">Complete your upgrade, ${{name}}</div>
    </div>
    <div class="card"><div id="checkout-inner"></div></div>
  `;
  renderCard();
}}

async function startPayment() {{
  if (!selectedPlan || !userData) return;
  const btn = document.getElementById('payBtn');
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span> Creating order...';

  if (userData.provider === 'paddle') {{
    // Paddle: redirect to Paddle hosted checkout
    try {{
      const res = await fetch(API + '/api/payment/paddle/create-checkout', {{
        method: 'POST', headers: {{'Content-Type':'application/json'}},
        body: JSON.stringify({{user_id: userData.user_id, plan: selectedPlan.id}}),
      }});
      if (!res.ok) {{
        const err = await res.json().catch(() => ({{}}));
        throw new Error(err.detail || 'Failed to create checkout');
      }}
      const data = await res.json();
      window.location.href = data.url;
    }} catch(e) {{
      btn.disabled = false;
      btn.textContent = 'Continue to Payment →';
      showState('⚠', 'Order failed', e.message || 'Could not create your order. Try again from the app.');
    }}
    return;
  }}

  // Razorpay flow
  try {{
    const orderRes = await fetch(API + '/api/payment/checkout-order', {{
      method: 'POST', headers: {{'Content-Type':'application/json'}},
      body: JSON.stringify({{user_id: userData.user_id, plan: selectedPlan.id}}),
    }});
    if (!orderRes.ok) {{
      const err = await orderRes.json().catch(() => ({{}}));
      throw new Error(err.detail || 'Failed to create order');
    }}
    const order = await orderRes.json();
    const options = {{
      key: userData.pub_key,
      amount: selectedPlan.amount,
      currency: selectedPlan.currency,
      name: 'Orieon',
      description: selectedPlan.name,
      order_id: order.order_id,
      prefill: {{email: userData.email, name: userData.name}},
      theme: {{color: '#FF5C1A'}},
      handler: async function(response) {{
        const payload = {{
          razorpay_order_id: response.razorpay_order_id,
          razorpay_payment_id: response.razorpay_payment_id,
          razorpay_signature: response.razorpay_signature,
          user_id: userData.user_id,
        }};
        const MAX_RETRIES = 4;
        let attempt = 0;
        const tryVerify = async () => {{
          attempt++;
          btn.innerHTML = '<span class="spinner"></span> Verifying' + (attempt > 1 ? ' (attempt ' + attempt + ')...' : '...');
          try {{
            const vRes = await fetch(API + '/api/payment/verify', {{
              method: 'POST', headers: {{'Content-Type':'application/json'}},
              body: JSON.stringify(payload),
            }});
            if (vRes.ok) {{ showSuccess(await vRes.json()); return; }}
            if (vRes.status === 409) {{ showSuccess({{razorpay_payment_id: response.razorpay_payment_id}}); return; }}
            btn.disabled = false;
            btn.textContent = 'Verification failed — contact support (ID: ' + response.razorpay_payment_id + ')';
          }} catch(e) {{
            if (attempt < MAX_RETRIES) {{
              const delay = Math.pow(2, attempt - 1) * 1000;
              btn.innerHTML = '<span class="spinner"></span> Retrying in ' + (delay/1000) + 's...';
              await new Promise(r => setTimeout(r, delay));
              return tryVerify();
            }}
            btn.disabled = false;
            btn.innerHTML = 'Could not reach server — your payment is safe<br><small style="font-weight:400;font-size:10px;opacity:.7">Payment ID: ' + response.razorpay_payment_id + ' — restart the app, your license will load automatically.</small>';
          }}
        }};
        await tryVerify();
      }},
      modal: {{ondismiss: function() {{ btn.disabled = false; btn.textContent = 'Pay ' + selectedPlan.price; }}}},
    }};
    new Razorpay(options).open();
  }} catch(e) {{
    btn.disabled = false;
    btn.textContent = 'Pay ' + selectedPlan.price;
    showState('⚠', 'Order failed', e.message || 'Could not create your order. Try again from the app.');
  }}
}}

function showSuccess(data) {{
  stopTimer();
  const expiresAt = data.expires_at ? new Date(data.expires_at) : null;
  const fmtDate = d => d ? d.toLocaleDateString('en-GB', {{day:'2-digit',month:'short',year:'numeric'}}) : '—';
  const txnId = (data.razorpay_payment_id || '').replace('pay_', '');
  document.getElementById('app').innerHTML = `
    <div style="text-align:center;padding:60px 24px;max-width:380px;">
      <div style="width:64px;height:64px;background:rgba(74,222,128,.12);border-radius:50%;display:flex;align-items:center;justify-content:center;margin:0 auto 16px;">
        <svg width="32" height="32" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="11" stroke="#4ade80" stroke-width="1.5"/><path d="M7 12.5l3.5 3.5 6.5-7" stroke="#4ade80" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
      </div>
      <h1 style="margin:0 0 8px;font-size:20px;font-weight:700;color:#fff;">Payment Successful!</h1>
      <p style="margin:0 0 20px;font-size:12px;color:#666;line-height:1.7;">Your Orieon Premium subscription is now active. A receipt has been sent to your email.</p>
      <div style="background:#161618;border:1px solid #2a2a2e;border-radius:10px;padding:14px 16px;font-size:12px;color:#555;line-height:1.7;">
        Valid until <strong style="color:#ccc;">${{fmtDate(expiresAt)}}</strong><br>
        ${{txnId ? 'Txn: <span style="font-family:monospace;">' + txnId + '</span>' : ''}}
      </div>
      <p style="margin-top:16px;font-size:11px;color:#444;">The Orieon app has been notified. You can close this tab.</p>
    </div>`;
}}

// For Razorpay, load SDK. For Paddle, no SDK needed (redirect flow).
function loadRazorpayIfNeeded(provider, cb) {{
  if (provider !== 'razorpay') {{ cb(); return; }}
  const s = document.createElement('script');
  s.src = 'https://checkout.razorpay.com/v1/checkout.js';
  s.onload = cb;
  s.onerror = () => cb(true);
  document.body.appendChild(s);
}}

init();
</script>
</body>
</html>""", status_code=200, headers={"Content-Type": "text/html; charset=utf-8"})


@router.get("/my-subscription")
async def my_subscription(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return subscription status + payment history for the web dashboard."""
    now = datetime.now(timezone.utc)

    # Active license
    lic_result = await db.execute(
        select(License)
        .where(License.user_id == current_user.id, License.is_revoked == False)
        .order_by(License.expires_at.desc())
    )
    lic = lic_result.scalars().first()
    is_active = bool(lic and lic.expires_at > now)
    tier = lic.tier if lic else "free"
    expires_at = lic.expires_at.isoformat() if (lic and is_active) else None

    tier_labels = {"premium": "Pro", "free_trial": "Free Trial", "free": "Free"}
    plan_label = tier_labels.get(tier, tier.title())

    # Payment history
    pay_result = await db.execute(
        select(Payment)
        .where(Payment.user_id == current_user.id, Payment.status == "captured")
        .order_by(Payment.created_at.desc())
        .limit(20)
    )
    payments = pay_result.scalars().all()

    return {
        "tier": tier,
        "is_active": is_active,
        "plan_label": plan_label,
        "expires_at": expires_at,
        "payments": [
            {
                "id": str(p.id),
                "plan": p.plan,
                "amount": p.amount,
                "currency": p.currency,
                "status": p.status,
                "created_at": p.created_at.isoformat() if p.created_at else None,
                "invoice_number": p.invoice_number or "",
                "payment_provider": p.payment_provider or "",
            }
            for p in payments
        ],
    }
