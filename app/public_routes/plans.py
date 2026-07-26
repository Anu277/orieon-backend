"""Public geo-aware pricing endpoint."""

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from sqlalchemy import select as sa_select

from ..database import async_session
from ..geo import build_plans_cache, geolocate_ip, get_client_ip, get_plans_cache, get_pricing_from_cache
from ..models import Plan

router = APIRouter()


@router.get("/api/plans")
async def get_plans(request: Request):
    """Public endpoint — returns geo-aware pricing for the visitor's country."""
    # Build cache lazily on first call
    if await get_plans_cache() is None:
        async with async_session() as db:
            plans_result = await db.execute(
                sa_select(Plan).where(Plan.is_active == True).order_by(Plan.duration_days)
            )
            db_plans = plans_result.scalars().all()

            from ..models import Setting as _Setting
            settings_rows = (await db.execute(sa_select(_Setting).where(_Setting.key.in_([
                "PAYMENT_MODE", "FREE_TRIAL_ENABLED", "FREE_TRIAL_MODE",
                "FREE_TRIAL_MONTHS", "FREE_TRIAL_UNTIL_DATE",
            ])))).scalars().all()
            settings_map = {s.key: s.value for s in settings_rows}

        monthly_plan = next((p for p in db_plans if p.duration_days < 365), None)
        yearly_plan = next((p for p in db_plans if p.duration_days >= 365), None)

        india_monthly = monthly_plan.amount if monthly_plan else 14900
        india_yearly = yearly_plan.amount if yearly_plan else 99900
        india_features = yearly_plan.features if yearly_plan else ""
        monthly_name = monthly_plan.name if monthly_plan else "Premium - Monthly"
        yearly_name = yearly_plan.name if yearly_plan else "Premium - Yearly"
        free_features = yearly_plan.free_features if yearly_plan else ""

        payment_mode = settings_map.get("PAYMENT_MODE", "paid")
        trial_enabled = settings_map.get("FREE_TRIAL_ENABLED", "false").lower() == "true"
        trial_mode = settings_map.get("FREE_TRIAL_MODE", "months")
        trial_months = int(settings_map.get("FREE_TRIAL_MONTHS", "1") or "1")
        trial_until_date = settings_map.get("FREE_TRIAL_UNTIL_DATE", "")

        # Derive a single trial_days value for the banner
        if payment_mode == "free":
            trial_days = -1          # completely free, no trial concept
        elif trial_enabled:
            if trial_mode == "months":
                trial_days = trial_months * 30
            elif trial_mode == "until_date" and trial_until_date:
                from datetime import date as _date
                try:
                    delta = (_date.fromisoformat(trial_until_date) - _date.today()).days
                    trial_days = max(delta, 0)
                except ValueError:
                    trial_days = 0
            else:
                trial_days = 0
        else:
            trial_days = 0

        await build_plans_cache(india_monthly, india_yearly, india_features, monthly_name, yearly_name, trial_days, free_features, payment_mode)

    # Detect country — CF header first, fall back to ip-api for local dev
    cf_country = request.headers.get("CF-IPCountry", "").strip().upper()
    is_vpn = False

    if cf_country and cf_country not in ("", "XX", "T1"):
        country_code = cf_country
    else:
        ip = get_client_ip(request)
        geo = await geolocate_ip(ip)
        country_code = geo.get("country_code", "")
        is_vpn = geo.get("is_vpn", False)

    pricing = await get_pricing_from_cache(country_code, is_vpn)
    return JSONResponse(
        content=pricing,
        headers={"Cache-Control": "private, no-store"},
    )
