"""Admin licensing: code generation, bulk extend, license modification, manual subscribe, revoke, reset-to-free."""

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...database import get_db
from ...deps import log_admin_action
from ...license_utils import sign_license
from ...models import ActivationCode, Device, License, Payment, User
from ._shared import generate_code

router = APIRouter()


# ── Schemas ──────────────────────────────────────────────────────────────────


class GenerateCodesRequest(BaseModel):
    count: int = 1
    tier: str = "premium"
    duration_days: int = 365
    source: str = "admin_manual"

    @field_validator('count')
    @classmethod
    def validate_count(cls, v: int) -> int:
        if v < 1 or v > 100:
            raise ValueError('count must be between 1 and 100')
        return v

    @field_validator('tier')
    @classmethod
    def validate_tier(cls, v: str) -> str:
        if v not in ('free_trial', 'premium'):
            raise ValueError('tier must be free_trial or premium')
        return v

    @field_validator('duration_days')
    @classmethod
    def validate_duration(cls, v: int) -> int:
        if v < 1 or v > 3650:
            raise ValueError('duration_days must be between 1 and 3650')
        return v


class BulkExtendRequest(BaseModel):
    extend_days: int
    target: str = "all_trial"  # "all_trial", "all", "premium"

    @field_validator('extend_days')
    @classmethod
    def validate_extend_days(cls, v: int) -> int:
        if v < 1 or v > 3650:
            raise ValueError('extend_days must be between 1 and 3650')
        return v

    @field_validator('target')
    @classmethod
    def validate_target(cls, v: str) -> str:
        if v not in ('all_trial', 'all', 'premium'):
            raise ValueError('target must be all_trial, all, or premium')
        return v


class ModifyLicenseRequest(BaseModel):
    action: str  # "revoke", "extend", "change_tier"
    extend_days: int = 0
    new_tier: str = ""

    @field_validator('action')
    @classmethod
    def validate_action(cls, v: str) -> str:
        if v not in ('revoke', 'extend', 'change_tier'):
            raise ValueError('action must be revoke, extend, or change_tier')
        return v

    @field_validator('new_tier')
    @classmethod
    def validate_new_tier(cls, v: str) -> str:
        if v and v not in ('free_trial', 'premium'):
            raise ValueError('new_tier must be free_trial or premium')
        return v

    @field_validator('extend_days')
    @classmethod
    def validate_extend_days(cls, v: int) -> int:
        if v < 0 or v > 3650:
            raise ValueError('extend_days must be between 0 and 3650')
        return v


class ManualSubscribeRequest(BaseModel):
    """Grant a subscription to a user. Search by email, user_id, or device hardware_id."""
    email: str = ""
    user_id: str = ""
    hardware_id: str = ""
    tier: str = "premium"
    duration_days: int = 365


@router.post("/generate-codes")
async def gen_codes(body: GenerateCodesRequest, db: AsyncSession = Depends(get_db)):
    codes = []
    for _ in range(body.count):
        code_str = generate_code()
        code = ActivationCode(
            code=code_str,
            tier=body.tier,
            duration_days=body.duration_days,
            source=body.source,
        )
        db.add(code)
        codes.append(code_str)
    await db.commit()
    return {"codes": codes}


@router.post("/bulk-extend")
async def bulk_extend(body: BulkExtendRequest, db: AsyncSession = Depends(get_db)):
    now = datetime.now(timezone.utc)
    query = select(License).where(License.is_revoked == False)

    if body.target == "all_trial":
        query = query.where(License.tier == "free_trial")
    elif body.target == "premium":
        query = query.where(License.tier == "premium")
    # "all" = no filter

    result = await db.execute(query)
    licenses = result.scalars().all()

    count = 0
    for lic in licenses:
        lic.expires_at = lic.expires_at + timedelta(days=body.extend_days)
        # Re-sign the license with new expiry
        lic.license_key = sign_license(
            str(lic.user_id), lic.hardware_id, lic.tier, lic.expires_at
        )
        count += 1

    await db.commit()
    return {"ok": True, "licenses_updated": count}


@router.put("/license/{license_id}")
async def modify_license(
    license_id: str, body: ModifyLicenseRequest, db: AsyncSession = Depends(get_db)
):
    lic = await db.get(License, license_id)
    if lic is None:
        raise HTTPException(404, "License not found")

    if body.action == "revoke":
        lic.is_revoked = True
    elif body.action == "extend":
        lic.expires_at = lic.expires_at + timedelta(days=body.extend_days)
        lic.license_key = sign_license(
            str(lic.user_id), lic.hardware_id, lic.tier, lic.expires_at
        )
    elif body.action == "change_tier":
        lic.tier = body.new_tier
        lic.license_key = sign_license(
            str(lic.user_id), lic.hardware_id, lic.tier, lic.expires_at
        )
    else:
        raise HTTPException(400, f"Unknown action: {body.action}")

    await db.commit()
    return {"ok": True, "license_id": str(lic.id), "action": body.action}


# ── Payments ─────────────────────────────────────────────────────────────────


@router.get("/payments")
async def get_payments(
    db: AsyncSession = Depends(get_db),
    status: str = Query(None),
    user_email: str = Query(None),
    limit: int = Query(50, le=200),
):
    """View all payment records with filtering."""
    query = select(Payment).order_by(Payment.created_at.desc())
    if status:
        query = query.where(Payment.status == status)
    if user_email:
        # Escape LIKE wildcards to prevent wildcard injection (%, _)
        safe_email = user_email.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        query = query.where(Payment.user_email.ilike(f"%{safe_email}%"))
    result = await db.execute(query.limit(limit))
    payments = result.scalars().all()
    return {
        "count": len(payments),
        "payments": [
            {
                "id": str(p.id),
                "user_id": str(p.user_id) if p.user_id else None,
                "user_email": p.user_email,
                "hardware_id": p.hardware_id,
                "razorpay_order_id": p.razorpay_order_id,
                "razorpay_payment_id": p.razorpay_payment_id,
                "plan": p.plan,
                "amount": p.amount,
                "currency": p.currency,
                "status": p.status,
                "activation_code": p.activation_code,
                "license_id": str(p.license_id) if p.license_id else None,
                "ip_address": p.ip_address,
                "created_at": p.created_at.isoformat() if p.created_at else None,
                "captured_at": p.captured_at.isoformat() if p.captured_at else None,
            }
            for p in payments
        ],
    }


# ── Manual Subscription ─────────────────────────────────────────────────────


@router.post("/subscribe")
async def manual_subscribe(body: ManualSubscribeRequest, db: AsyncSession = Depends(get_db)):
    """Admin manually subscribes a user/device."""
    now = datetime.now(timezone.utc)

    # Find user by email, user_id, or hardware_id
    user = None
    if body.user_id:
        user = await db.get(User, body.user_id)
    elif body.email:
        result = await db.execute(select(User).where(User.email == body.email.lower()))
        user = result.scalar_one_or_none()
    elif body.hardware_id:
        dev_result = await db.execute(select(Device).where(Device.hardware_id == body.hardware_id))
        device = dev_result.scalar_one_or_none()
        if device:
            user = await db.get(User, device.user_id)

    if not user:
        raise HTTPException(404, "User not found. Provide a valid email, user_id, or hardware_id.")

    # Get user's devices to issue licenses for
    dev_result = await db.execute(
        select(Device).where(Device.user_id == user.id)
    )
    devices = dev_result.scalars().all()

    if not devices:
        raise HTTPException(404, "User has no registered devices")

    # Target hardware_id: specific device if given, else the most recently seen
    if body.hardware_id:
        target_hw = body.hardware_id
    else:
        target_hw = sorted(devices, key=lambda d: d.last_seen or now, reverse=True)[0].hardware_id

    expires_at = now + timedelta(days=body.duration_days)

    # Revoke any existing license for this user+device
    existing_result = await db.execute(
        select(License).where(
            License.user_id == user.id,
            License.hardware_id == target_hw,
            License.is_revoked == False,
        )
    )
    for old_lic in existing_result.scalars().all():
        old_lic.is_revoked = True

    # Issue new license
    license_key = sign_license(str(user.id), target_hw, body.tier, expires_at)
    lic = License(
        user_id=user.id,
        license_key=license_key,
        tier=body.tier,
        expires_at=expires_at,
        hardware_id=target_hw,
    )
    db.add(lic)
    await db.commit()

    return {
        "ok": True,
        "user_email": user.email,
        "hardware_id": target_hw,
        "tier": body.tier,
        "expires_at": expires_at.isoformat(),
        "duration_days": body.duration_days,
    }


@router.put("/users/{user_id}/revoke-subscription")
async def revoke_subscription(user_id: str, request: Request = None, db: AsyncSession = Depends(get_db)):
    """Revoke ALL active licenses for a user across all devices."""
    user = await db.get(User, user_id)
    if not user:
        raise HTTPException(404, "User not found")
    result = await db.execute(
        select(License).where(License.user_id == user.id, License.is_revoked == False)
    )
    revoked = 0
    for lic in result.scalars().all():
        lic.is_revoked = True
        revoked += 1
    await db.commit()
    await log_admin_action(request, "subscription_revoked", f"Revoked {revoked} license(s) for {user.email}", db)
    return {"ok": True, "user_email": user.email, "licenses_revoked": revoked}


@router.put("/users/{user_id}/reset-to-free")
async def reset_to_free(user_id: str, request: Request = None, db: AsyncSession = Depends(get_db)):
    """Revoke all paid licenses and issue a fresh free trial for this user."""
    from ...deps import get_free_trial_months, get_setting

    user = await db.get(User, user_id)
    if not user:
        raise HTTPException(404, "User not found")

    # Revoke all existing licenses
    result = await db.execute(
        select(License).where(License.user_id == user.id, License.is_revoked == False)
    )
    for lic in result.scalars().all():
        lic.is_revoked = True

    # Get the user's most recent device
    dev_result = await db.execute(
        select(Device).where(Device.user_id == user.id).order_by(Device.last_seen.desc())
    )
    device = dev_result.scalar_one_or_none()
    hw_id = device.hardware_id if device else ""

    # Issue new free trial
    now = datetime.now(timezone.utc)
    trial_mode = await get_setting(db, "FREE_TRIAL_MODE", "months")
    if trial_mode == "until_date":
        until_str = await get_setting(db, "FREE_TRIAL_UNTIL_DATE", "")
        if until_str:
            try:
                expires_at = datetime.fromisoformat(until_str).replace(tzinfo=timezone.utc)
                if expires_at <= now:
                    expires_at = now + timedelta(days=30)
            except ValueError:
                expires_at = now + timedelta(days=30)
        else:
            expires_at = now + timedelta(days=30)
    else:
        free_months = await get_free_trial_months(db)
        if free_months == -1:
            expires_at = now + timedelta(days=365 * 100)
        else:
            expires_at = now + timedelta(days=max(free_months, 1) * 30)

    license_key = sign_license(str(user.id), hw_id, "free_trial", expires_at)
    new_lic = License(
        user_id=user.id,
        license_key=license_key,
        tier="free_trial",
        expires_at=expires_at,
        hardware_id=hw_id,
    )
    db.add(new_lic)
    await db.commit()
    await log_admin_action(request, "user_reset_to_free", f"User {user.email} reset to free trial (expires {expires_at.strftime('%Y-%m-%d')})", db)

    return {
        "ok": True,
        "user_email": user.email,
        "new_tier": "free_trial",
        "expires_at": expires_at.isoformat(),
    }
