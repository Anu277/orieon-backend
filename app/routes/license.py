"""License routes: validate, activate code."""

import logging
from datetime import datetime, timedelta, timezone

logger = logging.getLogger("orieon.license")

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..database import get_db
from ..db_concurrency import db_write_slot
from ..deps import get_current_user, get_max_devices
from ..license_utils import sign_license, verify_license
from ..models import ActivationCode, Device, License, User
from ..rate_limit_helper import require_rate_limit

router = APIRouter(prefix="/api/license", tags=["license"])


# ── Schemas ──────────────────────────────────────────────────────────────────


def _validate_hwid(v: str) -> str:
    import re
    if not re.match(r'^[a-zA-Z0-9\-_]{8,128}$', v):
        raise ValueError("Invalid hardware_id format")
    return v


class ValidateRequest(BaseModel):
    license_key: str = Field(..., max_length=4096)
    hardware_id: str = Field(..., min_length=8, max_length=128)
    session_token: str = Field(default="", max_length=4096)

    @field_validator("hardware_id")
    @classmethod
    def hardware_id_format(cls, v: str) -> str:
        return _validate_hwid(v)


class ActivateRequest(BaseModel):
    activation_code: str = Field(..., min_length=36, max_length=36)
    hardware_id: str = Field(..., min_length=8, max_length=128)
    user_id: str = Field(default="", max_length=64)  # ignored — derived from JWT

    @field_validator("hardware_id")
    @classmethod
    def hardware_id_format(cls, v: str) -> str:
        return _validate_hwid(v)

    @field_validator("activation_code")
    @classmethod
    def activation_code_format(cls, v: str) -> str:
        import re
        if not re.match(r'^ORIEON(-[A-Z0-9]{5}){5}$', v.upper().strip()):
            raise ValueError("Invalid activation code format")
        return v.upper().strip()


# ── Routes ───────────────────────────────────────────────────────────────────


@router.post("/validate")
async def validate_license(body: ValidateRequest, db: AsyncSession = Depends(get_db)):
    async with db_write_slot():
        return await _validate_license_impl(body, db)


async def _validate_license_impl(body: ValidateRequest, db: AsyncSession):
    # If PAYMENT_MODE=free, skip all license checks — everyone gets premium
    from ..models import Setting as _Setting
    payment_mode_row = await db.get(_Setting, "PAYMENT_MODE")
    if payment_mode_row and payment_mode_row.value == "free":
        return {
            "valid": True,
            "tier": "premium",
            "expires_at": (datetime.now(timezone.utc) + timedelta(days=36500)).isoformat(),
            "days_remaining": 36500,
            "beta_mode": True,
        }

    # 1. Verify JWT signature and decode
    claims = verify_license(body.license_key)
    if claims is None:
        raise HTTPException(403, detail={"valid": False, "reason": "invalid_signature"})

    # 2. Check hardware_id matches
    if claims.get("hwid") != body.hardware_id:
        raise HTTPException(403, detail={"valid": False, "reason": "hardware_mismatch"})

    # 3. If session_token provided, verify the license belongs to the logged-in user
    #    Prevents copying another user's license.key file on the same device
    if body.session_token:
        from ..license_utils import verify_session_token
        session_claims = verify_session_token(body.session_token)
        session_user_id = session_claims.get("sub") if session_claims else None
        if session_user_id and str(claims.get("sub", "")) != str(session_user_id):
            raise HTTPException(403, detail={"valid": False, "reason": "user_mismatch"})

    # 3. Check expiry (JWT library checks this, but be explicit)
    exp = claims.get("exp", 0)
    now = int(datetime.now(timezone.utc).timestamp())
    if exp < now:
        raise HTTPException(403, detail={"valid": False, "reason": "expired"})

    # 4. Check server-side revocation
    result = await db.execute(
        select(License)
        .where(
            License.user_id == claims["sub"],
            License.hardware_id == body.hardware_id,
            License.is_revoked == False,
        )
        .order_by(License.expires_at.desc())
    )
    lic = result.scalars().first()
    if lic is None or lic.is_revoked:
        raise HTTPException(403, detail={"valid": False, "reason": "revoked"})

    jwt_expires_at = datetime.fromtimestamp(exp, tz=timezone.utc)
    db_expires_at = lic.expires_at.replace(tzinfo=timezone.utc) if lic.expires_at.tzinfo is None else lic.expires_at

    # Re-issue if admin extended expiry OR changed tier (e.g. upgraded free → premium)
    jwt_tier = claims.get("tier", "free")
    renewed_key = None
    if db_expires_at > jwt_expires_at or lic.tier != jwt_tier:
        renewed_key = sign_license(
            str(lic.user_id), body.hardware_id, lic.tier, db_expires_at
        )
        lic.license_key = renewed_key
        await db.commit()

    actual_expires = max(jwt_expires_at, db_expires_at)
    days_remaining = (actual_expires - datetime.now(timezone.utc)).days

    resp = {
        "valid": True,
        "tier": lic.tier,
        "expires_at": actual_expires.isoformat(),
        "days_remaining": max(0, days_remaining),
    }
    if renewed_key:
        resp["renewed_key"] = renewed_key

    return resp


@router.post("/activate")
async def activate_code(body: ActivateRequest, db: AsyncSession = Depends(get_db), current_user: User = Depends(get_current_user)):
    # Rate limit: 5 attempts per 15 minutes per user
    rl_key = f"activate:{current_user.id}"
    await require_rate_limit(rl_key, 5, 900, "Too many activation attempts. Please wait {retry_after} seconds.")
    # Global rate limit per code — blocks multi-account brute force on the same code
    code_rl_key = f"activate-code:{body.activation_code}"
    await require_rate_limit(code_rl_key, 10, 3600, "Too many attempts on this code. Please wait {retry_after} seconds.")

    async with db_write_slot():
        return await _activate_code_impl(body, db, current_user)


async def _activate_code_impl(body: ActivateRequest, db: AsyncSession, current_user: User):
    # user_id is always derived from JWT — body.user_id is ignored
    user = current_user

    # Find and lock activation code atomically (prevents race condition)
    result = await db.execute(
        select(ActivationCode)
        .where(ActivationCode.code == body.activation_code.upper().strip())
        .with_for_update()  # Row-level lock — blocks concurrent activation
    )
    code_row = result.scalar_one_or_none()
    if code_row is None:
        raise HTTPException(404, "Invalid activation code")

    # Block free trial activation if FREE_TRIAL_ENABLED=false
    if code_row.tier == "free_trial":
        from ..models import Setting as _Setting
        ft_row = await db.get(_Setting, "FREE_TRIAL_ENABLED")
        if ft_row and ft_row.value == "false":
            raise HTTPException(403, "Free trials are not available. Please choose a paid plan.")

    # Enforce ownership — code must belong to the logged-in user
    if code_row.owner_user_id is not None:
        if str(code_row.owner_user_id) != str(current_user.id):
            raise HTTPException(403, "This activation code belongs to a different account")
    elif code_row.redeemed_by is not None:
        # Legacy codes without owner_user_id: lock to first redeemer
        if str(code_row.redeemed_by) != str(current_user.id):
            raise HTTPException(403, "This activation code belongs to a different account")
        # Same user re-redeeming — fall through and re-issue license below

    # Check device limit
    max_devices = await get_max_devices(db)
    count_result = await db.execute(
        select(func.count()).select_from(Device).where(Device.user_id == user.id)
    )
    device_count = count_result.scalar()

    # Check if device already registered
    dev_result = await db.execute(
        select(Device).where(
            Device.user_id == user.id, Device.hardware_id == body.hardware_id
        )
    )
    existing_device = dev_result.scalar_one_or_none()

    if existing_device is None and device_count >= max_devices:
        raise HTTPException(403, f"Device limit reached ({max_devices}/{max_devices} slots used). To activate on this device, raise a support ticket from your profile — select 'Switch Device' or 'Lost Device' and our team will free up a slot within 24 hours.")

    if existing_device is None:
        device = Device(user_id=user.id, hardware_id=body.hardware_id)
        db.add(device)

    # Check if this device already has an active license for this code — re-issue it
    existing_lic_result = await db.execute(
        select(License).where(
            License.user_id == user.id,
            License.hardware_id == body.hardware_id,
            License.is_revoked == False,
            License.activation_code_id == code_row.id,
        )
    )
    existing_lic = existing_lic_result.scalars().first()

    now = datetime.now(timezone.utc)

    # Preserve original expiry so all devices on the same code expire together
    # First redemption sets the clock; subsequent devices inherit that expiry
    if code_row.redeemed_at:
        expires_at = code_row.redeemed_at + timedelta(days=code_row.duration_days)
        if expires_at < now:
            raise HTTPException(403, "This activation code has expired")
    else:
        expires_at = now + timedelta(days=code_row.duration_days)

    # Mark code as redeemed (idempotent for same user)
    code_row.redeemed_by = user.id
    if not code_row.redeemed_at:
        code_row.redeemed_at = now

    # Mark free trial as used on the user record
    if code_row.tier == "free_trial":
        user.free_trial_used = True
    license_key = sign_license(
        str(user.id), body.hardware_id, code_row.tier, expires_at
    )

    if existing_lic:
        # Re-issue on same device — update the key in place (e.g. after reinstall)
        existing_lic.license_key = license_key
        existing_lic.expires_at = expires_at
    else:
        lic = License(
            user_id=user.id,
            license_key=license_key,
            tier=code_row.tier,
            expires_at=expires_at,
            hardware_id=body.hardware_id,
            activation_code_id=code_row.id,
        )
        db.add(lic)

    await db.commit()
    logger.info(
        f"activate: code={code_row.code} user={user.email} "
        f"hardware={body.hardware_id} tier={code_row.tier} expires={expires_at.date()}"
    )

    return {
        "license_key": license_key,
        "tier": code_row.tier,
        "expires_at": expires_at.isoformat(),
        "days_granted": code_row.duration_days,
    }
