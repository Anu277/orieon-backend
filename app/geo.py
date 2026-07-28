"""IP geolocation + country-wise pricing/provider using ip-api.com (free tier)."""

import asyncio
import json
import logging
import httpx
from typing import Optional
from fastapi import Request
from .config import settings
from .redis_client import get_redis

logger = logging.getLogger("orieon.geo")

_PLANS_URL = "https://api.orieon.in/api/plans"


async def purge_plans_cache() -> None:
    """Purge Cloudflare edge cache for /api/plans (all country variants)."""
    if not settings.CLOUDFLARE_ZONE_ID or not settings.CLOUDFLARE_PURGE_TOKEN:
        logger.warning("[cf-purge] Cloudflare credentials not configured, skipping cache purge")
        return

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                f"https://api.cloudflare.com/client/v4/zones/{settings.CLOUDFLARE_ZONE_ID}/purge_cache",
                headers={"Authorization": f"Bearer {settings.CLOUDFLARE_PURGE_TOKEN}", "Content-Type": "application/json"},
                json={"files": [_PLANS_URL]},
            )
            if resp.status_code == 200 and resp.json().get("success"):
                logger.info("[cf-purge] /api/plans cache purged successfully")
            else:
                logger.warning(f"[cf-purge] Purge failed: {resp.status_code} {resp.text}")
    except Exception as e:
        logger.warning(f"[cf-purge] Purge error: {e}")


def purge_plans_cache_bg() -> None:
    """Fire-and-forget cache purge — safe to call from sync context."""
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            asyncio.create_task(purge_plans_cache())
        else:
            loop.run_until_complete(purge_plans_cache())
    except Exception:
        pass


def get_client_ip(request: Request) -> str:
    """Return the real client IP.
    Priority: CF-Connecting-IP (Cloudflare proxy) → X-Forwarded-For → direct host.
    api.orieon.in is Cloudflare-proxied so GCP sees CF's edge IP in XFF; the real
    user IP is only in CF-Connecting-IP.
    """
    cf_ip = request.headers.get("CF-Connecting-IP", "").strip()
    if cf_ip:
        return cf_ip
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else ""

# ── Plans cache (Redis, falls back to a local dict without REDIS_URL) ────────
# Built from DB (India INR) + Paddle API (international prices)
# Keyed by country code. Refreshed via admin endpoint.
_PLANS_CACHE_KEY = "cache:plans"
_local_plans_cache: Optional[dict] = None


async def get_plans_cache() -> Optional[dict]:
    redis = get_redis()
    if redis is not None:
        try:
            raw = await redis.get(_PLANS_CACHE_KEY)
            return json.loads(raw) if raw is not None else None
        except Exception:
            logger.warning("[plans] Redis error, falling back to local cache", exc_info=True)
    return _local_plans_cache


async def set_plans_cache(cache: dict) -> None:
    global _local_plans_cache
    redis = get_redis()
    if redis is not None:
        try:
            # No TTL — this cache is invalidated explicitly on pricing changes,
            # not time-based, matching the original in-memory behavior.
            await redis.set(_PLANS_CACHE_KEY, json.dumps(cache))
            return
        except Exception:
            logger.warning("[plans] Redis write failed, using local cache fallback", exc_info=True)
    _local_plans_cache = cache


async def invalidate_plans_cache() -> None:
    global _local_plans_cache
    _local_plans_cache = None
    redis = get_redis()
    if redis is not None:
        try:
            await redis.delete(_PLANS_CACHE_KEY)
        except Exception:
            logger.warning("[plans] Redis error during cache invalidation", exc_info=True)


async def build_plans_cache(india_monthly: int, india_yearly: int, india_features: str = "", india_monthly_name: str = "Premium - Monthly", india_yearly_name: str = "Premium - Yearly", free_trial_days: int = 7, free_features: str = "", payment_mode: str = "paid") -> dict:
    """
    Build the full plans cache from DB India prices + Paddle international prices.
    india_monthly / india_yearly are in paise (smallest INR unit).
    Returns a dict keyed by country code with full pricing info.
    """
    cache = {}

    # India entry from DB
    cache["IN"] = {
        "country_code": "IN",
        "currency": "INR",
        "monthly": india_monthly,
        "yearly": india_yearly,
        **_display_fields(india_monthly, india_yearly, "INR"),
        "provider": "razorpay",
        "monthly_name": india_monthly_name,
        "yearly_name": india_yearly_name,
        "features": india_features,
        "free_features": free_features,
        "free_trial_days": free_trial_days,
        "payment_mode": payment_mode,
    }

    # All other countries from COUNTRY_PRICING table
    for cc, p in COUNTRY_PRICING.items():
        if cc == "IN":
            continue
        cur = p["currency"]
        m = p["monthly"]
        y = p["yearly"]
        cache[cc] = {
            "country_code": cc,
            "currency": cur,
            "monthly": m,
            "yearly": y,
            **_display_fields(m, y, cur),
            "provider": p["provider"],
            "monthly_name": india_monthly_name,
            "yearly_name": india_yearly_name,
            "features": india_features,
            "free_features": free_features,
            "free_trial_days": free_trial_days,
            "payment_mode": payment_mode,
        }

    # Default (VPN / unknown)
    p = _DEFAULT_PRICING
    cur = p["currency"]
    m, y = p["monthly"], p["yearly"]
    cache["__default__"] = {
        "country_code": "",
        "currency": cur,
        "monthly": m,
        "yearly": y,
        **_display_fields(m, y, cur),
        "provider": p["provider"],
        "monthly_name": india_monthly_name,
        "yearly_name": india_yearly_name,
        "features": india_features,
        "free_features": free_features,
        "free_trial_days": free_trial_days,
        "payment_mode": payment_mode,
        "is_vpn": True,
    }

    await set_plans_cache(cache)
    return cache


async def get_pricing_from_cache(country_code: str, is_vpn: bool = False, db=None) -> dict:
    """Get pricing for a country from cache. Falls back to __default__ if not found."""
    cache = await get_plans_cache()
    if not cache:
        # Cache not built yet — fall back to live geo table
        return await get_pricing_for_country(country_code, is_vpn, db)
    if is_vpn or not country_code:
        entry = cache.get("__default__", {})
        entry = entry.copy()
        entry["is_vpn"] = True
        return entry
    entry = cache.get(country_code.upper(), cache.get("__default__", {}))
    entry = entry.copy()
    entry["is_vpn"] = False
    return entry

# ── Country → (currency, monthly_amount, yearly_amount, provider) ─────────────
# Amounts are in the smallest unit of the currency (paise for INR, cents for USD/GBP/etc.)
# For zero-decimal currencies (JPY, KRW, IDR, VND) amount = face value.

_ZERO_DECIMAL = {"JPY", "KRW", "IDR", "VND", "NGN", "PKR", "BDT"}

COUNTRY_PRICING: dict[str, dict] = {
    "IN":  {"currency": "INR",  "monthly":   14900, "yearly":   99900, "provider": "razorpay"},
    "US":  {"currency": "USD",  "monthly":     900, "yearly":    7900, "provider": "paddle"},
    "GB":  {"currency": "GBP",  "monthly":     700, "yearly":    5900, "provider": "paddle"},
    "AU":  {"currency": "AUD",  "monthly":    1200, "yearly":    9900, "provider": "paddle"},
    "DE":  {"currency": "EUR",  "monthly":     700, "yearly":    5900, "provider": "paddle"},
    "FR":  {"currency": "EUR",  "monthly":     700, "yearly":    5900, "provider": "paddle"},
    "NL":  {"currency": "EUR",  "monthly":     700, "yearly":    5900, "provider": "paddle"},
    "ES":  {"currency": "EUR",  "monthly":     700, "yearly":    5900, "provider": "paddle"},
    "IT":  {"currency": "EUR",  "monthly":     700, "yearly":    5900, "provider": "paddle"},
    "CA":  {"currency": "CAD",  "monthly":    1000, "yearly":    8500, "provider": "paddle"},
    "SG":  {"currency": "SGD",  "monthly":    1000, "yearly":    8500, "provider": "paddle"},
    "AE":  {"currency": "AED",  "monthly":    2500, "yearly":   19900, "provider": "paddle"},
    "JP":  {"currency": "JPY",  "monthly":     900, "yearly":    7500, "provider": "paddle"},
    "BR":  {"currency": "BRL",  "monthly":    1500, "yearly":   12000, "provider": "paddle"},
    "MX":  {"currency": "MXN",  "monthly":    4500, "yearly":   36900, "provider": "paddle"},
    "TR":  {"currency": "TRY",  "monthly":    5500, "yearly":   44900, "provider": "paddle"},
    "ZA":  {"currency": "ZAR",  "monthly":    4500, "yearly":   36900, "provider": "paddle"},
    "KR":  {"currency": "KRW",  "monthly":    7500, "yearly":   62000, "provider": "paddle"},
    "PL":  {"currency": "PLN",  "monthly":    1600, "yearly":   13000, "provider": "paddle"},
    "PK":  {"currency": "PKR",  "monthly":     499, "yearly":    3999, "provider": "paddle"},
    "BD":  {"currency": "BDT",  "monthly":     150, "yearly":    1199, "provider": "paddle"},
    "ID":  {"currency": "IDR",  "monthly":   25000, "yearly":  199000, "provider": "paddle"},
    "NG":  {"currency": "NGN",  "monthly":    1500, "yearly":   11999, "provider": "paddle"},
    "VN":  {"currency": "VND",  "monthly":   35000, "yearly":  279000, "provider": "paddle"},
    "PH":  {"currency": "PHP",  "monthly":    8500, "yearly":   69900, "provider": "paddle"},
}

# Default fallback (VPN / unknown country) — USD
_DEFAULT_PRICING = {"currency": "USD", "monthly": 900, "yearly": 7900, "provider": "paddle"}


def _display_fields(monthly: int, yearly: int, currency: str) -> dict:
    """monthly/yearly/strike/savings display strings for a monthly+yearly price pair."""
    strike = monthly * 12
    return {
        "monthly_display": _format_amount(monthly, currency),
        "yearly_display": _format_amount(yearly, currency),
        "yearly_strike_display": _format_amount(strike, currency),
        "yearly_savings_display": _format_amount(strike - yearly, currency),
    }


def _format_amount(amount: int, currency: str) -> str:
    """Human-readable price string."""
    symbols = {
        "INR": "₹", "USD": "$", "GBP": "£", "EUR": "€", "AUD": "A$",
        "CAD": "C$", "SGD": "S$", "AED": "AED ", "JPY": "¥",
        "BRL": "R$", "MXN": "MXN ", "TRY": "₺", "ZAR": "R",
        "KRW": "₩", "PLN": "zł", "PKR": "₨", "BDT": "৳",
        "IDR": "Rp", "NGN": "₦", "VND": "₫", "PHP": "₱",
    }
    sym = symbols.get(currency, currency + " ")
    if currency in _ZERO_DECIMAL:
        return f"{sym}{amount:,}"
    return f"{sym}{amount / 100:,.0f}"


async def get_pricing_for_country(country_code: str, is_vpn: bool = False, db=None) -> dict:
    """Return pricing dict for a country. Falls back to USD if VPN or unknown.

    India (Razorpay) reads amount/currency from the `plans` DB table — the
    same source the website's /api/plans reads — rather than the hardcoded
    COUNTRY_PRICING table, so admin-panel price changes take effect on
    checkout too. COUNTRY_PRICING remains the source for all other
    countries (Paddle), which have no corresponding DB rows.
    """
    if is_vpn or not country_code:
        pricing = _DEFAULT_PRICING.copy()
        pricing["is_vpn"] = True
        pricing["country_code"] = ""
    elif country_code.upper() == "IN" and db is not None:
        from .models import Plan
        monthly_plan = await db.get(Plan, "premium_monthly")
        yearly_plan = await db.get(Plan, "premium_yearly")
        fallback = COUNTRY_PRICING["IN"]
        pricing = {
            "currency": "INR",
            "monthly": monthly_plan.amount if monthly_plan and monthly_plan.is_active else fallback["monthly"],
            "yearly": yearly_plan.amount if yearly_plan and yearly_plan.is_active else fallback["yearly"],
            "provider": "razorpay",
        }
        pricing["is_vpn"] = False
        pricing["country_code"] = "IN"
    else:
        pricing = COUNTRY_PRICING.get(country_code.upper(), _DEFAULT_PRICING).copy()
        pricing["is_vpn"] = False
        pricing["country_code"] = country_code.upper()

    pricing.update(_display_fields(pricing["monthly"], pricing["yearly"], pricing["currency"]))
    return pricing


async def geolocate_ip(ip: str) -> dict:
    """
    Returns country_code, city, region, is_vpn.
    Primary: ip-api.com (includes VPN/proxy flags).
    Fallback: ipinfo.io (no VPN detection but reliable from GCP).
    Returns {} on failure.
    """
    if not ip or ip in ("127.0.0.1", "::1", "localhost", "unknown"):
        return {}
    # Skip private/internal IPs — link-local, RFC1918, loopback ranges
    import ipaddress
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_link_local or addr.is_loopback or addr.is_reserved:
            return {}
    except ValueError:
        return {}

    async with httpx.AsyncClient(timeout=3.0) as client:
        # Primary: ip-api.com
        try:
            resp = await client.get(
                f"http://ip-api.com/json/{ip}?fields=status,countryCode,city,regionName,proxy,hosting",
            )
            if resp.status_code == 200:
                data = resp.json()
                if data.get("status") == "success":
                    is_vpn = bool(data.get("proxy") or data.get("hosting"))
                    return {
                        "country_code": data.get("countryCode", ""),
                        "city": data.get("city", ""),
                        "region": data.get("regionName", ""),
                        "is_vpn": is_vpn,
                    }
        except Exception:
            pass

        # Fallback: ipinfo.io (free, reliable from GCP, no VPN detection)
        try:
            resp = await client.get(f"https://ipinfo.io/{ip}/json")
            if resp.status_code == 200:
                data = resp.json()
                country = data.get("country", "")
                if country:
                    return {
                        "country_code": country,
                        "city": data.get("city", ""),
                        "region": data.get("region", ""),
                        "is_vpn": False,
                    }
        except Exception:
            pass

    return {}
