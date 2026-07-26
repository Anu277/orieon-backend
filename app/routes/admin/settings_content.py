"""Admin settings, site content, plans CRUD, notifications, alert channels, plans cache."""

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...config import settings as app_settings
from ...database import get_db
from ...deps import require_admin, log_admin_action
from ...models import License, Notification, Plan, Setting

router = APIRouter()


async def _invalidate_plan_caches() -> None:
    """Called after any plan/pricing change: clear site-content + plans caches, purge CDN."""
    from ...main import invalidate_site_content_cache
    from ...geo import invalidate_plans_cache, purge_plans_cache_bg
    await invalidate_site_content_cache()
    await invalidate_plans_cache()
    purge_plans_cache_bg()


# ── Schemas ──────────────────────────────────────────────────────────────────


class UpdateSettingsRequest(BaseModel):
    settings: dict[str, str]


class PushNotificationRequest(BaseModel):
    title: str
    message: str
    type: str = "info"
    target: str = "all"
    target_user_id: str | None = None
    expires_at: str | None = None

    @field_validator('type')
    @classmethod
    def validate_type(cls, v: str) -> str:
        if v not in ('info', 'warning', 'error', 'success'):
            raise ValueError('type must be info, warning, error, or success')
        return v

    @field_validator('target')
    @classmethod
    def validate_target(cls, v: str) -> str:
        if v not in ('all', 'specific_user'):
            raise ValueError('target must be all or specific_user')
        return v

    @field_validator('title')
    @classmethod
    def validate_title(cls, v: str) -> str:
        if not v.strip() or len(v) > 200:
            raise ValueError('title must be 1-200 characters')
        return v.strip()

    @field_validator('message')
    @classmethod
    def validate_message(cls, v: str) -> str:
        if not v.strip() or len(v) > 2000:
            raise ValueError('message must be 1-2000 characters')
        return v.strip()


@router.get("/settings")
async def get_settings(db: AsyncSession = Depends(get_db)):
    """List all settings as key-value pairs."""
    result = await db.execute(select(Setting))
    settings = result.scalars().all()
    rows = [{"key": s.key, "value": s.value} for s in settings]
    # Inject read-only env-based entries for the UI
    rows.append({"key": "PADDLE_SANDBOX", "value": "true" if app_settings.PADDLE_SANDBOX else "false"})
    rows.append({"key": "ENVIRONMENT", "value": "sandbox" if app_settings.PADDLE_SANDBOX else "production"})
    return {"settings": rows}


ALLOWED_SETTINGS_KEYS = {
    "FREE_TRIAL_MONTHS", "FREE_UNTIL_DATE", "MAX_DEVICES_PER_USER", "LICENSE_PREMIUM_DAYS", "MAX_TRIAL_DEVICES_PER_HWID",
    "PAYMENT_MODE", "FREE_TRIAL_ENABLED",
    "app_version", "app_min_version", "app_download_url", "app_release_notes", "app_release_date",
    # Rate limit overrides (RL_*)
    *(f"RL_{x}" for x in [
        "SIGNUP_MAX", "SIGNUP_WINDOW", "LOGIN_MAX", "LOGIN_WINDOW",
        "VERIFY_EMAIL_MAX", "VERIFY_EMAIL_WINDOW", "FORGOT_PASSWORD_MAX", "FORGOT_PASSWORD_WINDOW",
        "RESET_PASSWORD_MAX", "RESET_PASSWORD_WINDOW", "FEEDBACK_MAX", "FEEDBACK_WINDOW",
        "ISSUES_MAX", "ISSUES_WINDOW", "PAYMENT_CREATE_MAX", "PAYMENT_CREATE_WINDOW",
        "ADMIN_LOGIN_MAX", "ADMIN_LOGIN_WINDOW",
    ]),
}


@router.put("/settings")
async def update_settings(
    body: UpdateSettingsRequest, request: Request = None, db: AsyncSession = Depends(get_db)
):
    # Validate keys against whitelist
    invalid_keys = [k for k in body.settings if k not in ALLOWED_SETTINGS_KEYS]
    if invalid_keys:
        raise HTTPException(400, f"Invalid settings keys: {', '.join(invalid_keys)}")

    for key, value in body.settings.items():
        # Validate value is reasonable (max 255 chars, no control characters)
        if len(str(value)) > 255:
            raise HTTPException(400, f"Value too long for key: {key}")
        # Rate limit values must be positive integers in a sane range
        if key.startswith("RL_"):
            try:
                rl_val = int(value)
                if not (1 <= rl_val <= 100_000):
                    raise HTTPException(400, f"{key} must be between 1 and 100000")
            except (ValueError, TypeError):
                raise HTTPException(400, f"{key} must be an integer")
        existing = await db.get(Setting, key)
        if existing:
            existing.value = str(value)
        else:
            db.add(Setting(key=key, value=str(value)))
    await db.commit()

    # Pricing-related keys affect the cached /api/plans response — clear it so
    # the change is visible immediately instead of waiting for a process restart.
    if any(k in ("FREE_TRIAL_MONTHS", "FREE_UNTIL_DATE", "PAYMENT_MODE", "FREE_TRIAL_ENABLED") for k in body.settings):
        await _invalidate_plan_caches()

    # If any rate limit keys were updated, reload the rate limiter
    rl_keys = {k: v for k, v in body.settings.items() if k.startswith("RL_")}
    if rl_keys:
        from ...security import reload_rate_limits
        reload_rate_limits(rl_keys)

    # Audit log — group update keys into a human-readable summary
    update_keys = list(body.settings.keys())
    if any(k.startswith("app_") for k in update_keys):
        action = "app_update_settings"
        details = f"App update config changed: {', '.join(f'{k}={v}' for k, v in body.settings.items() if k.startswith('app_'))}"
    elif any(k.startswith("RL_") for k in update_keys):
        action = "rate_limits_updated"
        details = f"Rate limits updated: {', '.join(update_keys)}"
    else:
        action = "settings_updated"
        details = f"Keys: {', '.join(f'{k}={v}' for k, v in body.settings.items())}"
    await log_admin_action(request, action, details, db)

    return {"ok": True, "updated": list(body.settings.keys())}


@router.post("/notifications")
async def push_notification(
    body: PushNotificationRequest, request: Request = None, db: AsyncSession = Depends(get_db)
):
    expires_at = None
    if body.expires_at:
        try:
            expires_at = datetime.fromisoformat(body.expires_at.replace("Z", "+00:00"))
        except ValueError:
            pass

    notif = Notification(
        title=body.title,
        message=body.message,
        type=body.type,
        target=body.target,
        target_user_id=body.target_user_id,
        expires_at=expires_at,
    )
    db.add(notif)
    await db.commit()
    await log_admin_action(request, "notification_pushed", f"[{body.type}] '{body.title}' → {body.target}", db)
    return {"ok": True, "notification_id": str(notif.id)}


@router.get("/notifications")
async def list_notifications(
    limit: int = Query(50, le=200),
    db: AsyncSession = Depends(get_db),
):
    """List notifications for the admin panel — excludes per-user system notifications."""
    result = await db.execute(
        select(Notification)
        .where(Notification.target.in_(["all", "premium", "trial", "admin_only"]))
        .order_by(Notification.created_at.desc())
        .limit(limit)
    )
    notifs = result.scalars().all()
    return {
        "notifications": [
            {
                "id": str(n.id),
                "title": n.title,
                "message": n.message,
                "type": n.type,
                "target": n.target,
                "target_user_id": str(n.target_user_id) if n.target_user_id else None,
                "created_at": n.created_at.isoformat() if n.created_at else None,
                "expires_at": n.expires_at.isoformat() if n.expires_at else None,
            }
            for n in notifs
        ]
    }


@router.delete("/notifications/{notification_id}")
async def delete_notification(notification_id: str, db: AsyncSession = Depends(get_db)):
    """Delete a notification."""
    notif = await db.get(Notification, notification_id)
    if not notif:
        raise HTTPException(404, "Notification not found")
    await db.delete(notif)
    await db.commit()
    return {"ok": True}


# ── Free Plan Configuration ─────────────────────────────────────────────────


class FreePlanConfigRequest(BaseModel):
    """Configure the free plan mode. Only one mode can be active at a time.
    - mode="months", months=6  → new signups get 6 months free
    - mode="until_date", until_date="2026-09-30"  → new signups are free until that date
    - mode="months", months=-1  → free forever
    """
    mode: str  # "months" or "until_date"
    months: int = 6
    until_date: str = ""  # ISO date like "2026-09-30"
    description: str = ""  # shown on the Free plan card in the app


@router.put("/free-plan")
async def configure_free_plan(body: FreePlanConfigRequest, request: Request = None, db: AsyncSession = Depends(get_db)):
    """Set the free plan mode. Enabling one disables the other."""
    if body.mode not in ("months", "until_date"):
        raise HTTPException(400, "mode must be 'months' or 'until_date'")

    # Update FREE_TRIAL_MODE
    mode_row = await db.get(Setting, "FREE_TRIAL_MODE")
    if mode_row:
        mode_row.value = body.mode
    else:
        db.add(Setting(key="FREE_TRIAL_MODE", value=body.mode))

    if body.mode == "months":
        # Set months, clear until_date
        months_row = await db.get(Setting, "FREE_TRIAL_MONTHS")
        if months_row:
            months_row.value = str(body.months)
        else:
            db.add(Setting(key="FREE_TRIAL_MONTHS", value=str(body.months)))

        date_row = await db.get(Setting, "FREE_TRIAL_UNTIL_DATE")
        if date_row:
            date_row.value = ""

    elif body.mode == "until_date":
        if not body.until_date:
            raise HTTPException(400, "until_date is required when mode is 'until_date'")
        # Validate date format
        try:
            datetime.fromisoformat(body.until_date)
        except ValueError:
            raise HTTPException(400, "until_date must be ISO format (e.g. 2026-09-30)")

        # Set until_date, clear months
        date_row = await db.get(Setting, "FREE_TRIAL_UNTIL_DATE")
        if date_row:
            date_row.value = body.until_date
        else:
            db.add(Setting(key="FREE_TRIAL_UNTIL_DATE", value=body.until_date))

        months_row = await db.get(Setting, "FREE_TRIAL_MONTHS")
        if months_row:
            months_row.value = "0"  # Disabled — until_date takes priority

    # Save free plan description
    desc_row = await db.get(Setting, "FREE_PLAN_DESCRIPTION")
    if desc_row:
        desc_row.value = body.description
    else:
        db.add(Setting(key="FREE_PLAN_DESCRIPTION", value=body.description))

    # Update existing free trial licenses — only extend, never shorten
    from datetime import timedelta
    now = datetime.now(timezone.utc)

    active_trials = await db.execute(
        select(License).where(
            License.tier == "free_trial",
            License.is_revoked == False,
            License.expires_at > now,
        )
    )
    updated_count = 0
    extended_licenses: list[License] = []

    if body.mode == "until_date":
        new_expiry = datetime.fromisoformat(body.until_date).replace(tzinfo=timezone.utc)
        for lic in active_trials.scalars().all():
            if new_expiry > lic.expires_at:
                lic.expires_at = new_expiry
                updated_count += 1
                extended_licenses.append(lic)

    elif body.mode == "months" and body.months > 0:
        for lic in active_trials.scalars().all():
            created = lic.issued_at.replace(tzinfo=timezone.utc) if lic.issued_at and lic.issued_at.tzinfo is None else (lic.issued_at or now)
            new_expiry = created + timedelta(days=body.months * 30)
            expires = lic.expires_at.replace(tzinfo=timezone.utc) if lic.expires_at and lic.expires_at.tzinfo is None else lic.expires_at
            if new_expiry > expires:
                lic.expires_at = new_expiry
                updated_count += 1
                extended_licenses.append(lic)

    elif body.mode == "months" and body.months == -1:
        forever = now + timedelta(days=365 * 100)
        for lic in active_trials.scalars().all():
            lic.expires_at = forever
            updated_count += 1
            extended_licenses.append(lic)

    # Delete any pending (unsent) free plan change notification — in case admin changed mind within 2 min
    pending = await db.execute(
        select(Notification).where(
            Notification.title.in_(["[Free Plan Update]", "Your free plan got extended!"]),
            Notification.send_after != None,
            Notification.send_after > now,
        )
    )
    for old_notif in pending.scalars().all():
        await db.delete(old_notif)

    # Send per-user notifications ONLY to users whose licenses were actually extended
    # Each notification uses the user's personality
    from ...personality import get_msg as p_msg
    from ...models import User

    for lic in extended_licenses:
        remaining_days = (lic.expires_at - now).days
        friendly_date = lic.expires_at.strftime('%B %d, %Y')

        # Look up user's personality
        user_row = await db.get(User, lic.user_id)
        p = user_row.personality if user_row and user_row.personality else 'friendly'

        if (body.mode == "months" and body.months == -1) or remaining_days > 365 * 10:
            title = p_msg(p, "extended_title")
            msg = p_msg(p, "extended_body_forever")
        else:
            remaining_months = remaining_days // 30
            if remaining_months > 0:
                time_str = f"{remaining_months} month{'s' if remaining_months != 1 else ''}"
            else:
                time_str = f"{remaining_days} day{'s' if remaining_days != 1 else ''}"
            title = p_msg(p, "extended_title")
            msg = p_msg(p, "extended_body", {"remaining": time_str, "date": friendly_date})

        db.add(Notification(
            title=title,
            message=msg,
            type="info",
            target="specific_user",
            target_user_id=lic.user_id,
            send_after=now + timedelta(minutes=2),
            expires_at=now + timedelta(days=30),
        ))

    # Single admin-visible summary (never delivered to users)
    if body.mode == "months" and body.months == -1:
        summary_msg = f"Set to unlimited (permanent free). {updated_count} license(s) extended."
    elif body.mode == "months":
        summary_msg = f"Set to {body.months} month(s). {updated_count} license(s) extended."
    else:
        summary_msg = f"Set to expire on {body.until_date}. {updated_count} license(s) extended."
    db.add(Notification(
        title="Free trial config updated",
        message=summary_msg,
        type="info",
        target="admin_only",
        expires_at=now + timedelta(days=7),
    ))

    await db.commit()
    await _invalidate_plan_caches()

    if body.mode == "months":
        detail = f"Free trial set to {body.months} month(s), {updated_count} licenses extended"
    else:
        detail = f"Free trial set to until {body.until_date}, {updated_count} licenses extended"
    await log_admin_action(request, "free_plan_updated", detail, db)

    return {
        "ok": True,
        "mode": body.mode,
        "months": body.months if body.mode == "months" else None,
        "until_date": body.until_date if body.mode == "until_date" else None,
        "licenses_extended": updated_count,
        "notification_delayed": "2 minutes — change again to cancel",
    }


@router.get("/site-content")
async def get_all_site_content(db: AsyncSession = Depends(get_db)):
    """Get all editable site content for admin."""
    from ...models import SiteContent
    result = await db.execute(select(SiteContent).order_by(SiteContent.section, SiteContent.key))
    rows = result.scalars().all()
    sections: dict[str, dict[str, str]] = {}
    for r in rows:
        sec = r.section or "other"
        if sec not in sections:
            sections[sec] = {}
        sections[sec][r.key] = r.value
    return {"sections": sections, "all": {r.key: r.value for r in rows}}


@router.put("/site-content")
async def update_site_content(body: dict, request: Request = None, db: AsyncSession = Depends(get_db)):
    """Update site content. Body: { "key": "value", ... }"""
    from ...models import SiteContent
    updated = 0
    if len(body) > 50:
        raise HTTPException(400, "Too many keys (max 50)")
    changed_keys = []
    for key, value in body.items():
        if not isinstance(key, str) or not isinstance(value, str):
            continue
        if len(key) > 100 or len(value) > 5000:
            raise HTTPException(400, f"Key or value too long for: {key[:50]}")
        row = await db.get(SiteContent, key)
        if row:
            row.value = value
            updated += 1
            changed_keys.append(key)
        else:
            # Auto-detect section from key prefix
            section = key.split(".")[0] if "." in key else "other"
            db.add(SiteContent(key=key, value=value, section=section))
            updated += 1
            changed_keys.append(key)
    await db.commit()
    from ...main import invalidate_site_content_cache
    await invalidate_site_content_cache()
    await log_admin_action(request, "site_content_updated", f"Updated {updated} keys: {', '.join(changed_keys[:10])}", db)
    return {"ok": True, "updated": updated}


@router.get("/alert-channels")
async def get_alert_channels():
    """Check which alert channels are configured."""
    from ...config import settings as cfg
    return {
        "discord_signups":       bool(cfg.DISCORD_WH_SIGNUPS),
        "discord_devices":       bool(cfg.DISCORD_WH_DEVICES),
        "discord_subscriptions": bool(cfg.DISCORD_WH_SUBSCRIPTIONS),
        "discord_alerts":        bool(cfg.DISCORD_WH_ALERTS),
        "discord_reports":       bool(cfg.DISCORD_WH_REPORTS),
        "discord_security":      bool(cfg.DISCORD_WH_SECURITY),
        "discord_activity":      bool(cfg.DISCORD_WH_ACTIVITY),
        "email_configured": bool(cfg.ADMIN_ALERT_EMAIL and cfg.RESEND_API_KEY),
    }


@router.get("/free-plan")
async def get_free_plan(db: AsyncSession = Depends(get_db)):
    """Get current free plan configuration."""
    mode_row = await db.get(Setting, "FREE_TRIAL_MODE")
    months_row = await db.get(Setting, "FREE_TRIAL_MONTHS")
    date_row = await db.get(Setting, "FREE_TRIAL_UNTIL_DATE")
    desc_row = await db.get(Setting, "FREE_PLAN_DESCRIPTION")

    mode = mode_row.value if mode_row else "months"
    months = int(months_row.value) if months_row and months_row.value else 4
    until_date = date_row.value if date_row else ""
    description = desc_row.value if desc_row else ""

    return {
        "mode": mode,
        "months": months,
        "months_active": mode == "months",
        "until_date": until_date,
        "until_date_active": mode == "until_date",
        "description": description,
    }


# ── Plans CRUD ───────────────────────────────────────────────────────────────


@router.get("/plans")
async def admin_get_plans(db: AsyncSession = Depends(get_db)):
    """List all plans (active and inactive)."""
    result = await db.execute(select(Plan).order_by(Plan.amount.desc()))
    plans = result.scalars().all()
    return {
        "plans": [
            {
                "id": p.id,
                "name": p.name,
                "amount": p.amount,
                "currency": p.currency,
                "description": p.description,
                "features": p.features or "",
                "duration_days": p.duration_days,
                "tier": p.tier,
                "is_active": p.is_active,
                "is_popular": p.is_popular,
                "created_at": p.created_at.isoformat() if p.created_at else None,
            }
            for p in plans
        ],
    }


class PlanCreateRequest(BaseModel):
    id: str              # e.g. "premium_quarterly"
    name: str            # "Premium - Quarterly"
    amount: int          # in paise (29900 = ₹299)
    currency: str = "INR"
    description: str = ""
    features: str = ""   # pipe-separated: "AI Transcription|Translation"
    duration_days: int
    tier: str = "premium"
    is_active: bool = True
    is_popular: bool = False


@router.post("/plans")
async def admin_create_plan(body: PlanCreateRequest, request: Request = None, db: AsyncSession = Depends(get_db)):
    """Create a new plan and notify all users."""
    existing = await db.get(Plan, body.id)
    if existing:
        raise HTTPException(409, f"Plan '{body.id}' already exists")
    plan = Plan(
        id=body.id,
        name=body.name,
        amount=body.amount,
        currency=body.currency,
        description=body.description,
        features=body.features,
        duration_days=body.duration_days,
        tier=body.tier,
        is_active=body.is_active,
        is_popular=body.is_popular,
    )
    db.add(plan)

    # Auto-notify users about new plan
    if body.is_active:
        price_str = f"₹{body.amount // 100}" if body.currency == "INR" else f"{body.amount // 100} {body.currency}"
        notif = Notification(
            title=f"New Plan Available: {body.name}",
            message=f"{body.name} is now available at {price_str} for {body.duration_days} days. Upgrade from your profile to get started.",
            type="promo",
            target="all",
        )
        db.add(notif)

    await db.commit()
    await _invalidate_plan_caches()
    price_str = f"₹{body.amount // 100}" if body.currency == "INR" else f"{body.amount // 100} {body.currency}"
    await log_admin_action(request, "plan_created", f"Plan '{body.id}' — {body.name} at {price_str} for {body.duration_days}d", db)
    return {"ok": True, "plan_id": plan.id}


class PlanUpdateRequest(BaseModel):
    name: str | None = None
    amount: int | None = None
    currency: str | None = None
    description: str | None = None
    features: str | None = None
    free_features: str | None = None
    free_trial_days: int | None = None
    duration_days: int | None = None
    tier: str | None = None
    is_active: bool | None = None
    is_popular: bool | None = None


@router.put("/plans/{plan_id}")
async def admin_update_plan(plan_id: str, body: PlanUpdateRequest, request: Request = None, db: AsyncSession = Depends(get_db)):
    """Update an existing plan's fields and notify users if price changed."""
    plan = await db.get(Plan, plan_id)
    if not plan:
        raise HTTPException(404, f"Plan '{plan_id}' not found")

    old_amount = plan.amount
    old_active = plan.is_active

    for field, value in body.model_dump(exclude_none=True).items():
        setattr(plan, field, value)

    # Notify users if price changed or plan reactivated
    price_changed = body.amount is not None and body.amount != old_amount
    reactivated = body.is_active is True and not old_active

    if price_changed or reactivated:
        currency = plan.currency or "INR"
        price_str = f"₹{plan.amount // 100}" if currency == "INR" else f"{plan.amount // 100} {currency}"
        if price_changed and plan.amount < old_amount:
            title = f"Price Drop: {plan.name}"
            message = f"{plan.name} is now {price_str} (was ₹{old_amount // 100}). Upgrade from your profile!"
            notif_type = "promo"
        elif reactivated:
            title = f"Plan Available Again: {plan.name}"
            message = f"{plan.name} is back at {price_str} for {plan.duration_days} days."
            notif_type = "update"
        else:
            title = f"Plan Updated: {plan.name}"
            message = f"{plan.name} pricing has been updated to {price_str}."
            notif_type = "info"

        notif = Notification(
            title=title,
            message=message,
            type=notif_type,
            target="all",
        )
        db.add(notif)

    await db.commit()
    await _invalidate_plan_caches()
    changed = ', '.join(f'{k}={v}' for k, v in body.model_dump(exclude_none=True).items())
    await log_admin_action(request, "plan_updated", f"Plan '{plan_id}': {changed}", db)
    return {"ok": True, "plan_id": plan.id}


@router.delete("/plans/{plan_id}")
async def admin_delete_plan(plan_id: str, request: Request = None, db: AsyncSession = Depends(get_db)):
    """Deactivate a plan (soft delete — keeps history intact)."""
    plan = await db.get(Plan, plan_id)
    if not plan:
        raise HTTPException(404, f"Plan '{plan_id}' not found")
    plan.is_active = False
    await db.commit()
    await _invalidate_plan_caches()
    await log_admin_action(request, "plan_deleted", f"Plan '{plan_id}' ({plan.name}) deactivated", db)
    return {"ok": True, "deactivated": plan_id}


@router.get("/plans-cache")
async def get_plans_cache_admin(_=Depends(require_admin)):
    """Return the current in-memory geo plans cache for admin inspection."""
    from ...geo import get_plans_cache
    cache = await get_plans_cache()
    return {"cache": cache, "built": cache is not None, "countries": len(cache) if cache else 0}


@router.post("/refresh-plans-cache")
async def refresh_plans_cache(request: Request, db: AsyncSession = Depends(get_db), _=Depends(require_admin)):
    """Rebuild the geo pricing cache from DB (India) + geo table. Call after updating plans in DB or Paddle."""
    from sqlalchemy import select as sa_select
    from ...models import Plan, Setting
    from ...geo import build_plans_cache, get_plans_cache
    from datetime import date as _date

    plans_result = await db.execute(
        sa_select(Plan).where(Plan.is_active == True).order_by(Plan.duration_days)
    )
    db_plans = plans_result.scalars().all()

    settings_rows = (await db.execute(sa_select(Setting).where(Setting.key.in_([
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

    if payment_mode == "free":
        trial_days = -1
    elif trial_enabled:
        if trial_mode == "months":
            trial_days = trial_months * 30
        elif trial_mode == "until_date" and trial_until_date:
            try:
                trial_days = max((_date.fromisoformat(trial_until_date) - _date.today()).days, 0)
            except ValueError:
                trial_days = 0
        else:
            trial_days = 0
    else:
        trial_days = 0

    cache = await build_plans_cache(india_monthly, india_yearly, india_features, monthly_name, yearly_name, trial_days, free_features, payment_mode)
    await log_admin_action(request, "refresh_plans_cache", f"Plans cache refreshed — {len(cache)} countries", db)

    return {"ok": True, "countries": len(cache), "india_monthly": india_monthly, "india_yearly": india_yearly}
