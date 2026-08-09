"""Plan catalog: geo-aware pricing, Paddle price catalog fetch/cache, DB plan fallback."""

import json
import logging
import re
from datetime import datetime, timezone

import httpx
from fastapi import APIRouter, HTTPException, Request
from sqlalchemy import select

from ...config import settings
from ...database import async_session
from ...geo import geolocate_ip, get_client_ip
from ...models import Plan
from ...rate_limit_helper import require_rate_limit
from ...redis_client import get_redis

logger = logging.getLogger("orieon.payment")
router = APIRouter()


async def _resolve_geo(request: Request) -> dict:
    """Geo lookup with DEV_FORCE_COUNTRY override (non-prod only)."""
    if settings.DEV_FORCE_COUNTRY and settings.DEPLOYMENT_ENV != "prod":
        logger.info(f"[geo] DEV_FORCE_COUNTRY override: {settings.DEV_FORCE_COUNTRY}")
        return {"country_code": settings.DEV_FORCE_COUNTRY.upper(), "is_vpn": False}
    ip = get_client_ip(request)
    return await geolocate_ip(ip)


def _format_amount_display(amount: int, currency: str) -> str:
    from ...geo import _format_amount
    return _format_amount(amount, currency)


def _yearly_strike_fields(p_amount: int, p_currency: str, p_duration_days: int, db_plans: list) -> tuple[str | None, str | None]:
    """Strike-through/savings display for a yearly plan, compared against the
    shortest active plan's monthly-equivalent rate. Shared by get_plans() and
    exchange_checkout_token() — same formula, same inputs shape."""
    yearly_strike = None
    yearly_savings = None
    if p_duration_days >= 365 and db_plans:
        shortest = min(db_plans, key=lambda x: x.duration_days)
        if shortest.duration_days < 365:
            periods = round(365 / shortest.duration_days)
            strike_amount = shortest.amount * periods
            if strike_amount > p_amount:
                yearly_strike = _format_amount_display(strike_amount, p_currency)
                yearly_savings = _format_amount_display(strike_amount - p_amount, p_currency)
    return yearly_strike, yearly_savings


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
# Two Redis keys: "fresh" expires after the TTL (drives the recompute decision),
# "stale" never expires on its own (always overwritten with the latest good
# fetch) so a Paddle outage can still serve the last known prices instead of
# an empty list — same stale-serve-on-failure behavior as the original
# in-memory single-dict version.
_PADDLE_PRICES_FRESH_KEY = "cache:paddle_prices:fresh"
_PADDLE_PRICES_STALE_KEY = "cache:paddle_prices:stale"
_PADDLE_PRICES_CACHE_TTL = 300  # 5 minutes
_local_paddle_prices_cache: dict = {"data": None, "fetched_at": 0.0}


async def get_paddle_prices() -> list[dict]:
    """Fetch active prices from Paddle's own catalog (international plans
    live entirely in Paddle's dashboard, not in our DB — that table is
    India/Razorpay only). Returns a list of plan-shaped dicts."""
    import time
    redis = get_redis()
    redis_ok = redis is not None

    if redis_ok:
        try:
            cached = await redis.get(_PADDLE_PRICES_FRESH_KEY)
            if cached is not None:
                return json.loads(cached)
        except Exception:
            logger.warning("[paddle-prices] Redis error, falling back to local cache", exc_info=True)
            redis_ok = False
    if not redis_ok:
        now = time.monotonic()
        if _local_paddle_prices_cache["data"] is not None and (now - _local_paddle_prices_cache["fetched_at"]) < _PADDLE_PRICES_CACHE_TTL:
            return _local_paddle_prices_cache["data"]

    try:
        resp = await paddle_request("GET", "/prices", params={"status": "active", "include": "product"})
    except HTTPException:
        # Paddle unreachable — serve stale cache if we have one, else empty
        if redis_ok:
            try:
                stale = await redis.get(_PADDLE_PRICES_STALE_KEY)
                return json.loads(stale) if stale is not None else []
            except Exception:
                logger.warning("[paddle-prices] Redis also unreachable while serving stale fallback", exc_info=True)
        return _local_paddle_prices_cache["data"] or []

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

    wrote_to_redis = False
    if redis_ok:
        try:
            serialized = json.dumps(plans)
            pipe = redis.pipeline()
            pipe.set(_PADDLE_PRICES_FRESH_KEY, serialized, ex=_PADDLE_PRICES_CACHE_TTL)
            pipe.set(_PADDLE_PRICES_STALE_KEY, serialized)  # no TTL — last known good
            await pipe.execute()
            wrote_to_redis = True
        except Exception:
            logger.warning("[paddle-prices] Redis write failed, using local cache fallback", exc_info=True)
    if not wrote_to_redis:
        _local_paddle_prices_cache["data"] = plans
        _local_paddle_prices_cache["fetched_at"] = time.monotonic()
    return plans


async def get_paddle_plan(plan_id: str) -> dict | None:
    """Look up one plan by its Paddle price ID."""
    for p in await get_paddle_prices():
        if p["id"] == plan_id:
            return p
    return None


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


# ── GET /api/payment/plans — geo-aware ────────────────────────────────────────

@router.get("/plans")
async def get_plans(request: Request):
    """Return geo-aware pricing. Country detected server-side from IP.

    No `Depends(get_db)` on this route — it's public, unauthenticated, and
    high-traffic (every visitor's pricing page load). Geo resolution and the
    Paddle price fetch (on a cache miss) are both external HTTP calls; doing
    them while a pooled DB connection sat open caused QueuePool exhaustion
    under load (same root cause as the /api/visit fix in
    public_routes/stats.py). DB access below is scoped to short, separate
    `async with async_session()` blocks around just the actual queries.
    """
    await require_rate_limit(f"payment-plans:{get_client_ip(request)}", 30, 60, "Too many requests. Please wait {retry_after} seconds.")
    from ...models import Setting as _Setting

    async with async_session() as db:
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

        async with async_session() as db:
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
            entry["yearly_strike"], entry["yearly_savings"] = _yearly_strike_fields(
                p.amount, p.currency, p.duration_days, db_plans
            )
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
