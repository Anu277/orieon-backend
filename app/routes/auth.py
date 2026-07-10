"""Auth routes: signup, login, verify-email, forgot-password."""

import logging
import re
import secrets
import string
from datetime import datetime, timedelta, timezone

logger = logging.getLogger("orieon.auth")

# Bump this whenever the Terms of Service / Privacy Policy materially change,
# so existing users' recorded consent can be tracked against the version they agreed to.
CURRENT_TERMS_VERSION = "2026-07"

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, EmailStr, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth_utils import hash_password, verify_password
from ..config import settings as app_settings
from ..database import get_db
from ..geo import geolocate_ip, get_client_ip
from ..security import log_security_alert
from ..deps import get_current_user, get_free_trial_months, get_max_devices, get_max_trial_devices, get_setting, require_app_client
from ..email_service import send_verification_email, send_password_reset_email, send_password_reset_link, send_new_device_email
from ..license_utils import create_session_token, sign_license
from ..models import Device, DeviceRemovalRequest, License, Notification, User
from ..device_fingerprint import (
    verify_hardware_id_signature,
    verify_client_fingerprint_signature,
    compute_device_fingerprint,
    build_fingerprint_components,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])


# ── Schemas ──────────────────────────────────────────────────────────────────


class DeviceInfo(BaseModel):
    device_name: str = Field(default="", max_length=128)
    gpu_name: str = Field(default="", max_length=256)
    ram_mb: int = Field(default=0, ge=0, le=2_097_152)  # max 2 TB


class DeviceFingerprint(BaseModel):
    """Device fingerprinting with HMAC signature for ownership proof.

    Field names/order must match src-tauri/src/device_fingerprint.rs and
    core/hw_fingerprint.cpp exactly — all three compute the same "|"-joined
    hash/HMAC message and must stay in lockstep.
    """
    bios_serial: str = Field(default="", max_length=128)
    cpu_model: str = Field(default="", max_length=256)
    machine_guid: str = Field(default="", max_length=128)
    system_uuid: str = Field(default="", max_length=128)
    baseboard_serial: str = Field(default="", max_length=128)
    tpm_ek_hash: str = Field(default="", max_length=256)
    hardware_id: str = Field(default="", min_length=0, max_length=128)
    hardware_id_signature: str = Field(default="", max_length=256)
    hw_signature_timestamp: int = Field(default=0)
    # Rust-computed HMAC over the raw components (anti-tamper, new clients only)
    client_signature: str = Field(default="", max_length=256)
    client_sig_timestamp: int = Field(default=0)

    @field_validator("hardware_id")
    @classmethod
    def hardware_id_format(cls, v: str) -> str:
        import re
        if not re.match(r'^[a-zA-Z0-9\-_]{8,128}$', v):
            raise ValueError("Invalid hardware_id format")
        return v


class SignupRequest(BaseModel):
    email: EmailStr
    password: str
    name: str = Field(..., min_length=1, max_length=128)
    country: str = Field(default="", max_length=2)
    device_fingerprint: DeviceFingerprint = DeviceFingerprint()
    device_info: DeviceInfo = DeviceInfo()
    personality: str = "friendly"  # friendly, genz, hype, witty, chill
    terms_accepted: bool = False


class LoginRequest(BaseModel):
    email: EmailStr
    password: str
    device_fingerprint: DeviceFingerprint = DeviceFingerprint()
    device_info: DeviceInfo = DeviceInfo()


class VerifyEmailRequest(BaseModel):
    email: EmailStr
    code: str


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class GenerateDeviceSignatureRequest(BaseModel):
    hardware_id: str = Field(..., min_length=8, max_length=128)


class GenerateDeviceSignatureResponse(BaseModel):
    signature: str
    timestamp: int


# ── Routes ───────────────────────────────────────────────────────────────────


@router.post("/generate-device-signature")
async def generate_device_signature(
    body: GenerateDeviceSignatureRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    _: None = Depends(require_app_client)
):
    """
    Generate HMAC-SHA256 signature for device ownership verification.

    Frontend calls this BEFORE login/signup to get a valid signature.
    Backend generates the signature using HMAC_DEVICE_KEY (secret).
    Frontend then uses this signature in the login/signup request.

    This proves the device knows the hardware_id without exposing the secret key to frontend.
    """
    import hmac
    import hashlib
    from datetime import datetime, timezone

    # Validate hardware_id format
    if not re.match(r'^[a-zA-Z0-9\-_]{8,128}$', body.hardware_id):
        raise HTTPException(422, "Invalid hardware_id format")

    # Generate timestamp (Unix seconds)
    timestamp = int(datetime.now(timezone.utc).timestamp())

    # Build message to sign
    message = f"{body.hardware_id}:{timestamp}"

    try:
        # Generate HMAC-SHA256 signature using secret key
        signature = hmac.new(
            app_settings.HMAC_DEVICE_KEY.encode(),
            message.encode(),
            hashlib.sha256
        ).hexdigest()

        logger.info(f"Device signature generated for hardware_id={body.hardware_id[:16]}...")

        return GenerateDeviceSignatureResponse(
            signature=signature,
            timestamp=timestamp
        )

    except Exception as e:
        logger.error(f"Failed to generate device signature: {e}")
        raise HTTPException(500, "Failed to generate device signature")


@router.post("/signup", status_code=201)
async def signup(body: SignupRequest, request: Request, db: AsyncSession = Depends(get_db), _: None = Depends(require_app_client)):
    if not app_settings.ENABLE_SIGNUPS:
        raise HTTPException(status_code=503, detail="Signups are temporarily closed. Please try again later.")
    # Check duplicate email
    existing = await db.execute(select(User).where(User.email == body.email.lower()))
    existing_user = existing.scalar_one_or_none()
    if existing_user:
        if not existing_user.email_verified:
            # Unverified — resend OTP and let them continue
            import asyncio as _asyncio, secrets as _secrets, string as _string
            verification_code = "".join(_secrets.choice(_string.digits) for _ in range(app_settings.VERIFICATION_CODE_LENGTH))
            existing_user.verification_code = verification_code
            existing_user.verification_code_sent_at = datetime.now(timezone.utc)
            await db.commit()
            _asyncio.create_task(send_verification_email(existing_user.email, verification_code, existing_user.name or ""))
            raise HTTPException(409, "unverified_resent")
        raise HTTPException(409, "Email already exists")

    if not body.terms_accepted:
        raise HTTPException(422, "You must accept the Terms of Service and Privacy Policy to create an account.")

    if len(body.password) < app_settings.MIN_PASSWORD_LENGTH:
        raise HTTPException(422, f"Password must be at least {app_settings.MIN_PASSWORD_LENGTH} characters")
    if app_settings.REQUIRE_PASSWORD_UPPERCASE and not re.search(r'[A-Z]', body.password):
        raise HTTPException(422, "Password must contain at least one uppercase letter")
    if app_settings.REQUIRE_PASSWORD_LOWERCASE and not re.search(r'[a-z]', body.password):
        raise HTTPException(422, "Password must contain at least one lowercase letter")
    if app_settings.REQUIRE_PASSWORD_DIGIT and not re.search(r'[0-9]', body.password):
        raise HTTPException(422, "Password must contain at least one digit")
    if app_settings.REQUIRE_PASSWORD_SYMBOL and not re.search(r'[!@#$%^&*()_+\-=\[\]{}|;:\'",.<>?/\\`~]', body.password):
        raise HTTPException(422, "Password must contain at least one symbol (!@#$%^&*...)")

    # Create user
    ip = get_client_ip(request)
    geo = await geolocate_ip(ip)

    verification_code = "".join(secrets.choice(string.digits) for _ in range(app_settings.VERIFICATION_CODE_LENGTH))
    user = User(
        email=body.email.lower(),
        password_hash=hash_password(body.password),
        name=body.name,
        country=body.country.upper()[:2] if body.country else geo.get("country_code", ""),
        verification_code=verification_code,
        verification_code_sent_at=datetime.now(timezone.utc),
        signup_ip=ip,
        geo_country=geo.get("country_code", ""),
        geo_city=geo.get("city", ""),
        personality=body.personality if body.personality in ('friendly', 'genz', 'hype', 'witty', 'chill') else 'friendly',
        terms_accepted_at=datetime.now(timezone.utc),
        terms_version=CURRENT_TERMS_VERSION,
    )
    db.add(user)
    await db.flush()  # get user.id

    # Register device - WITH FINGERPRINTING
    # Step 1: Verify HMAC signature (proves device ownership) — REQUIRED, not optional.
    # A missing signature is treated the same as an invalid one: it means the
    # request didn't come from a genuine signed client (e.g. a hand-crafted API call).
    if not body.device_fingerprint.hardware_id_signature:
        await db.rollback()
        logger.warning("Device verification failed for signup: missing signature")
        raise HTTPException(401, detail="Device verification failed: missing signature")
    is_valid, reason = verify_hardware_id_signature(
        hardware_id=body.device_fingerprint.hardware_id,
        signature=body.device_fingerprint.hardware_id_signature,
        timestamp=body.device_fingerprint.hw_signature_timestamp,
        hmac_key=app_settings.HMAC_DEVICE_KEY
    )
    if not is_valid:
        await db.rollback()
        logger.warning(f"Device verification failed for signup: {reason}")
        raise HTTPException(401, detail=f"Device verification failed: {reason}")

    # Step 1b: Verify Rust-signed client signature over the raw components
    # (anti-tamper) — REQUIRED, not optional, when the server has a key configured.
    if app_settings.CLIENT_FINGERPRINT_KEY:
        if not body.device_fingerprint.client_signature:
            await db.rollback()
            logger.warning("Client fingerprint verification failed for signup: missing signature")
            raise HTTPException(401, detail="Device verification failed")
        is_valid, reason = verify_client_fingerprint_signature(
            bios_serial=body.device_fingerprint.bios_serial,
            cpu_model=body.device_fingerprint.cpu_model,
            machine_guid=body.device_fingerprint.machine_guid,
            system_uuid=body.device_fingerprint.system_uuid,
            baseboard_serial=body.device_fingerprint.baseboard_serial,
            hardware_id=body.device_fingerprint.hardware_id,
            signature=body.device_fingerprint.client_signature,
            timestamp=body.device_fingerprint.client_sig_timestamp,
            client_key=app_settings.CLIENT_FINGERPRINT_KEY,
        )
        if not is_valid:
            await db.rollback()
            logger.warning(f"Client fingerprint verification failed for signup: {reason}")
            raise HTTPException(401, detail="Device verification failed")

    # Step 2: Compute fingerprint hash from 5 core device identifiers
    device_fingerprint_hash = compute_device_fingerprint(
        bios_serial=body.device_fingerprint.bios_serial,
        cpu_model=body.device_fingerprint.cpu_model,
        machine_guid=body.device_fingerprint.machine_guid,
        system_uuid=body.device_fingerprint.system_uuid,
        baseboard_serial=body.device_fingerprint.baseboard_serial,
    )

    # Step 3: Build components JSON (5 core identifiers)
    fingerprint_components = build_fingerprint_components(
        bios_serial=body.device_fingerprint.bios_serial,
        cpu_model=body.device_fingerprint.cpu_model,
        machine_guid=body.device_fingerprint.machine_guid,
        system_uuid=body.device_fingerprint.system_uuid,
        baseboard_serial=body.device_fingerprint.baseboard_serial,
    )

    # Step 4: Create device with fingerprint (5 core identifiers)
    device = Device(
        user_id=user.id,
        hardware_id=body.device_fingerprint.hardware_id,
        last_ip=ip,

        # Fingerprint fields (5 core hardware identifiers - every device has these)
        bios_serial=body.device_fingerprint.bios_serial,
        cpu_model=body.device_fingerprint.cpu_model,
        machine_guid=body.device_fingerprint.machine_guid,
        system_uuid=body.device_fingerprint.system_uuid,
        baseboard_serial=body.device_fingerprint.baseboard_serial,

        # Fingerprint hash
        device_fingerprint=device_fingerprint_hash,
        fingerprint_verified=True if body.device_fingerprint.hardware_id_signature else False,
        fingerprint_verified_at=datetime.now(timezone.utc) if body.device_fingerprint.hardware_id_signature else None,
        fingerprint_components=fingerprint_components,

        # Hardware ID signature — verification already succeeded above (or we'd
        # have returned 401 before reaching here), so this is always True/set.
        hardware_id_signature=body.device_fingerprint.hardware_id_signature,
        hw_signature_timestamp=datetime.fromtimestamp(body.device_fingerprint.hw_signature_timestamp, tz=timezone.utc),
        hw_signature_verified=True,

        # System info (for diagnostics/records, not fingerprinting)
        device_name=body.device_info.device_name,
        gpu_name=body.device_info.gpu_name,
        ram_mb=body.device_info.ram_mb,
    )
    db.add(device)

    # Log for debugging
    logger.info(f"Device registered: user={user.id} fingerprint={device_fingerprint_hash[:16]}...")

    # Welcome notification only — no license issued on signup
    from ..personality import get_msg
    p = user.personality or 'friendly'

    db.add(Notification(
        title=get_msg(p, "welcome_title"),
        message=get_msg(p, "welcome_body"),
        type="info",
        target="specific_user",
        target_user_id=user.id,
        expires_at=datetime.now(timezone.utc) + timedelta(days=60),
    ))

    await db.commit()

    lic = None

    max_devices = await get_max_devices(db)

    # Send verification email (non-blocking, fire-and-forget)
    import asyncio

    asyncio.create_task(
        send_verification_email(user.email, verification_code, body.name)
    )

    # Discord alert — new signup (user_id only, not email)
    from ..discord import alert_new_signup
    alert_new_signup(str(user.id), geo.get("country_code", ""))

    return {
        "user_id": str(user.id),
        "message": "Verification email sent",
        "device_registered": True,
        "devices_remaining": max_devices - 1,
        "trial_license": {
            "key": lic.license_key,
            "tier": lic.tier,
            "expires_at": lic.expires_at.isoformat(),
        } if lic else None,
        "personality": user.personality or "friendly",
    }


@router.post("/start-trial")
async def start_trial(request: Request, db: AsyncSession = Depends(get_db), current_user: User = Depends(get_current_user), _: None = Depends(require_app_client)):
    """User clicks 'Start Free Trial' in app — generates code, emails it, returns status."""
    from ..models import ActivationCode
    from .payment import generate_activation_code
    from ..email_service import send_free_trial_code_email, send_welcome_trial_email
    from ..security import rate_store

    user = current_user

    # Rate limit: 5 sends per day per user
    rl_key = f"start-trial:{user.id}"
    allowed, retry_after = rate_store.check(rl_key, 5, 86400)
    if not allowed:
        raise HTTPException(429, f"Too many code requests. Please wait {retry_after} seconds before trying again.")

    # Block trial if user already has an active PAID license — no point giving a trial to a paying customer
    paid_lic_result = await db.execute(
        select(License).where(
            License.user_id == user.id,
            License.tier != "free_trial",
            License.tier != "free",
            License.is_revoked == False,
            License.expires_at > datetime.now(timezone.utc),
        ).limit(1)
    )
    if paid_lic_result.scalar_one_or_none() is not None:
        raise HTTPException(409, "already_subscribed")

    # Already used trial — rate limit already consumed above (max 5/day enforced at backend)
    if user.free_trial_used:
        existing_lic = await db.execute(
            select(License).where(
                License.user_id == user.id,
                License.tier == "free_trial",
            ).order_by(License.issued_at.desc())
        )
        lic = existing_lic.scalars().first()
        started = lic.issued_at.strftime("%d %b %Y") if lic and lic.issued_at else "previously"
        until = lic.expires_at.strftime("%d %b %Y") if lic and lic.expires_at else "unknown"
        free_months = await get_free_trial_months(db)
        # Send a trial-active reminder email (user clicked resend — code already redeemed)
        import asyncio
        asyncio.create_task(
            send_welcome_trial_email(user.email, user.name or "", free_months, until)
        )
        raise HTTPException(409, f"trial_already_used:{started}:{until}")

    # Check hardware — limit trials per device across accounts
    hw_id = request.headers.get("x-hardware-id", "")
    if hw_id:
        max_trial_devices = await get_max_trial_devices(db)
        hw_count_result = await db.execute(
            select(func.count()).select_from(License).where(
                License.hardware_id == hw_id,
                License.tier == "free_trial",
                License.user_id != user.id,
            )
        )
        hw_count = hw_count_result.scalar() or 0
        if hw_count >= max_trial_devices:
            raise HTTPException(409, "trial_device_used")

    free_months = await get_free_trial_months(db)
    duration_days = max(free_months, 1) * 30

    # Check if user already has an unused trial code — resend it instead of generating new one
    existing_code_result = await db.execute(
        select(ActivationCode).where(
            ActivationCode.owner_user_id == user.id,
            ActivationCode.tier == "free_trial",
            ActivationCode.redeemed_by == None,
        ).order_by(ActivationCode.created_at.desc())
    )
    existing_code = existing_code_result.scalars().first()

    if existing_code:
        # Resend the same code
        code_str = existing_code.code
    else:
        # Generate a new activation code
        code_str = generate_activation_code()
        code = ActivationCode(
            code=code_str,
            tier="free_trial",
            duration_days=duration_days,
            source="self_serve",
            owner_user_id=user.id,
        )
        db.add(code)
        await db.commit()

    # Email the code
    import asyncio
    asyncio.create_task(
        send_free_trial_code_email(user.email, code_str, user.name or "", free_months)
    )

    return {
        "ok": True,
        "message": "Activation code sent to your email",
        "duration_days": duration_days,
    }


@router.post("/login")
async def login(body: LoginRequest, request: Request, db: AsyncSession = Depends(get_db), _: None = Depends(require_app_client)):
    # Per-email rate limit: 5 attempts per 5 minutes (prevents credential stuffing per account)
    from ..security import rate_store
    email_key = f"login-email:{body.email.lower()}"
    allowed, retry_after = rate_store.check(email_key, 5, 300)
    if not allowed:
        raise HTTPException(429, f"Too many login attempts for this email. Please wait {retry_after} seconds.")

    # Find user
    result = await db.execute(select(User).where(User.email == body.email.lower()))
    user = result.scalar_one_or_none()
    if user is None:
        raise HTTPException(401, "Invalid email or password")

    if user.is_blocked:
        raise HTTPException(403, "Account is blocked. Contact support.")

    if not verify_password(body.password, user.password_hash):
        import asyncio
        ip = get_client_ip(request)
        asyncio.create_task(log_security_alert(
            alert_type="brute_force",
            severity="medium",
            source_ip=ip,
            endpoint="/api/auth/login",
            details=f"Failed login attempt",
            device_id=body.device_fingerprint.hardware_id,  # traceable to a device (NOT request_body — that holds the password)
        ))
        raise HTTPException(401, "Invalid credentials")

    if not user.email_verified:
        raise HTTPException(403, "Email not verified")

    # DEVICE FINGERPRINTING: Verify HMAC signature (proves device ownership) — REQUIRED.
    # A missing signature means the request didn't come from a genuine signed
    # client (e.g. a hand-crafted API call bypassing the app entirely).
    if not body.device_fingerprint.hardware_id_signature:
        import asyncio as _asyncio
        ip = get_client_ip(request)
        _asyncio.create_task(log_security_alert(
            alert_type="tampered_signature",
            severity="high",
            source_ip=ip,
            endpoint="/api/auth/login",
            details="Device fingerprint verification failed: missing signature",
            device_id=body.device_fingerprint.hardware_id,
        ))
        raise HTTPException(401, detail="Device verification failed")
    is_valid, reason = verify_hardware_id_signature(
        hardware_id=body.device_fingerprint.hardware_id,
        signature=body.device_fingerprint.hardware_id_signature,
        timestamp=body.device_fingerprint.hw_signature_timestamp,
        hmac_key=app_settings.HMAC_DEVICE_KEY
    )
    if not is_valid:
        import asyncio as _asyncio
        ip = get_client_ip(request)
        _asyncio.create_task(log_security_alert(
            alert_type="tampered_signature",
            severity="high",
            source_ip=ip,
            endpoint="/api/auth/login",
            details=f"Device fingerprint verification failed: {reason}",
            device_id=body.device_fingerprint.hardware_id,
        ))
        raise HTTPException(401, detail="Device verification failed")

    # ANTI-TAMPER: Verify the Rust-signed client signature over the raw components.
    # Proves the hardware IDs weren't altered in the JS layer before submission.
    # REQUIRED when the server has a key configured.
    if app_settings.CLIENT_FINGERPRINT_KEY:
        if not body.device_fingerprint.client_signature:
            import asyncio as _asyncio
            ip = get_client_ip(request)
            _asyncio.create_task(log_security_alert(
                alert_type="tampered_components",
                severity="high",
                source_ip=ip,
                endpoint="/api/auth/login",
                details="Client fingerprint component verification failed: missing signature",
                device_id=body.device_fingerprint.hardware_id,
            ))
            raise HTTPException(401, detail="Device verification failed")
        is_valid, reason = verify_client_fingerprint_signature(
            bios_serial=body.device_fingerprint.bios_serial,
            cpu_model=body.device_fingerprint.cpu_model,
            machine_guid=body.device_fingerprint.machine_guid,
            system_uuid=body.device_fingerprint.system_uuid,
            baseboard_serial=body.device_fingerprint.baseboard_serial,
            hardware_id=body.device_fingerprint.hardware_id,
            signature=body.device_fingerprint.client_signature,
            timestamp=body.device_fingerprint.client_sig_timestamp,
            client_key=app_settings.CLIENT_FINGERPRINT_KEY,
        )
        if not is_valid:
            import asyncio as _asyncio
            ip = get_client_ip(request)
            _asyncio.create_task(log_security_alert(
                alert_type="tampered_components",
                severity="high",
                source_ip=ip,
                endpoint="/api/auth/login",
                details=f"Client fingerprint component verification failed: {reason}",
                device_id=body.device_fingerprint.hardware_id,
            ))
            raise HTTPException(401, detail="Device verification failed")

    # DEVICE FINGERPRINTING: Compute fingerprint hash from 5 core identifiers
    device_fingerprint_hash = compute_device_fingerprint(
        bios_serial=body.device_fingerprint.bios_serial,
        cpu_model=body.device_fingerprint.cpu_model,
        machine_guid=body.device_fingerprint.machine_guid,
        system_uuid=body.device_fingerprint.system_uuid,
        baseboard_serial=body.device_fingerprint.baseboard_serial,
    )

    # Check/register device - UPDATED to use fingerprint hash instead of hardware_id
    max_devices = await get_max_devices(db)
    dev_result = await db.execute(
        select(Device).where(
            Device.user_id == user.id,
            Device.device_fingerprint == device_fingerprint_hash
        )
    )
    device = dev_result.scalar_one_or_none()

    if device and device.is_blocked:
        raise HTTPException(403, "This device has been blocked. Contact support.")

    ip = get_client_ip(request)

    is_new_device = device is None
    # Always fetch device count once — reused below to avoid duplicate query
    count_result = await db.execute(
        select(func.count()).select_from(Device).where(Device.user_id == user.id)
    )
    device_count = count_result.scalar()
    # Compute devices_used early (before logging, which needs this variable)
    devices_used = device_count + (1 if is_new_device else 0)

    if device is None:
        if device_count >= max_devices:
            raise HTTPException(403, f"Device limit reached ({max_devices}/{max_devices} slots used). Raise a support ticket from your profile — select 'Switch Device' and our team will free up a slot within 24 hours.")

        # Also cap how many distinct accounts can share the same physical machine
        max_trial_devices = await get_max_trial_devices(db)
        hw_account_count_result = await db.execute(
            select(func.count()).select_from(Device).where(Device.hardware_id == body.device_fingerprint.hardware_id)
        )
        hw_account_count = hw_account_count_result.scalar()
        if hw_account_count >= max_trial_devices:
            raise HTTPException(403, f"This device is already linked to the maximum number of accounts ({max_trial_devices}). Contact support if you need access.")

        # Build fingerprint components JSON (5 core identifiers)
        fingerprint_components = build_fingerprint_components(
            bios_serial=body.device_fingerprint.bios_serial,
            cpu_model=body.device_fingerprint.cpu_model,
            machine_guid=body.device_fingerprint.machine_guid,
            system_uuid=body.device_fingerprint.system_uuid,
            baseboard_serial=body.device_fingerprint.baseboard_serial,
        )

        device = Device(
            user_id=user.id,
            hardware_id=body.device_fingerprint.hardware_id,
            last_ip=ip,

            # Fingerprinting fields (5 core hardware identifiers - every device has these)
            bios_serial=body.device_fingerprint.bios_serial,
            cpu_model=body.device_fingerprint.cpu_model,
            machine_guid=body.device_fingerprint.machine_guid,
            system_uuid=body.device_fingerprint.system_uuid,
            baseboard_serial=body.device_fingerprint.baseboard_serial,

            # Fingerprint hash
            device_fingerprint=device_fingerprint_hash,
            fingerprint_verified=True if body.device_fingerprint.hardware_id_signature else False,
            fingerprint_verified_at=datetime.now(timezone.utc) if body.device_fingerprint.hardware_id_signature else None,
            fingerprint_components=fingerprint_components,

            # Hardware ID signature — verification already succeeded above (or
            # we'd have returned 401 before reaching here), so always True/set.
            hardware_id_signature=body.device_fingerprint.hardware_id_signature,
            hw_signature_timestamp=datetime.fromtimestamp(body.device_fingerprint.hw_signature_timestamp, tz=timezone.utc),
            hw_signature_verified=True,

            # System info (for diagnostics/records, not fingerprinting)
            gpu_name=body.device_info.gpu_name,
            ram_mb=body.device_info.ram_mb,
        )
        db.add(device)

        logger.info(f"New device registered: user={user.id} fingerprint={device_fingerprint_hash[:16]}... (device {devices_used}/{max_devices})")
    else:
        # Returning device, existing row — refresh the signature record too,
        # since verification just succeeded again on this login.
        device.hardware_id_signature = body.device_fingerprint.hardware_id_signature
        device.hw_signature_timestamp = datetime.fromtimestamp(body.device_fingerprint.hw_signature_timestamp, tz=timezone.utc)
        device.hw_signature_verified = True
    device.last_seen = datetime.now(timezone.utc)
    device.last_ip = ip

    # Log device recognition status
    if is_new_device:
        logger.info(f"New device login: user={user.id} fingerprint={device_fingerprint_hash[:16]}... device_count={devices_used}/{max_devices}")
    else:
        logger.info(f"Returning device login: user={user.id} fingerprint={device_fingerprint_hash[:16]}...")

    # Backfill specs on existing devices too — fill any field that's blank so rows
    # registered before specs were sent get populated on the next login (non-destructive).
    di = body.device_info
    df = body.device_fingerprint
    if di.gpu_name and not device.gpu_name:
        device.gpu_name = di.gpu_name
    if di.ram_mb and not device.ram_mb:
        device.ram_mb = di.ram_mb
    if df.cpu_model and not device.cpu_model:
        device.cpu_model = df.cpu_model
    if df.bios_serial and not device.bios_serial:
        device.bios_serial = df.bios_serial
    if df.machine_guid and not device.machine_guid:
        device.machine_guid = df.machine_guid

    # Update login timestamps + IP
    now = datetime.now(timezone.utc)
    if user.first_login is None:
        user.first_login = now
    user.last_login = now
    user.last_login_ip = ip

    # Update geo if not set yet
    if not user.geo_country:
        geo = await geolocate_ip(ip)
        user.geo_country = geo.get("country_code", "")
        user.geo_city = geo.get("city", "")

    # Get active license for this specific device — prefer paid tiers over free_trial
    from sqlalchemy import case as sa_case
    lic_result = await db.execute(
        select(License)
        .where(
            License.user_id == user.id,
            License.hardware_id == body.device_fingerprint.hardware_id,
            License.is_revoked == False,
        )
        .order_by(
            # Paid licenses first, then by expiry descending
            sa_case((License.tier != "free_trial", 0), else_=1),
            License.expires_at.desc(),
        )
    )
    license_row = lic_result.scalars().first()

    await db.commit()

    session_token = create_session_token(str(user.id))

    license_info = None
    has_license_on_other_device = False

    if license_row:
        license_info = {
            "key": license_row.license_key,
            "tier": license_row.tier,
            "expires_at": license_row.expires_at.isoformat(),
            "hardware_id": license_row.hardware_id,
        }
    else:
        # No license bound to THIS device's hardware_id. A subscription (paid OR the
        # full-Pro free_trial) is an account-level entitlement, so honor it on any of
        # the user's devices instead of forcing manual re-activation (the recurring
        # "paid/trial user shows as free on a new device" bug — usually triggered when
        # the hardware_id drifts on reinstall). Look for any valid non-free license...
        other_lic_result = await db.execute(
            select(License)
            .where(
                License.user_id == user.id,
                License.is_revoked == False,
                License.expires_at > now,
                License.tier != "free",
            )
            # Prefer paid over free_trial when both exist.
            .order_by(
                sa_case((License.tier != "free_trial", 0), else_=1),
                License.expires_at.desc(),
            )
        )
        other_lic = other_lic_result.scalars().first()
        if other_lic:
            # The device limit (checked above at registration) already caps how many
            # devices an account can have, so auto-issuing here is safe: it mirrors the
            # entitlement onto this device by signing a license for this hardware_id.
            new_key = sign_license(
                str(user.id), body.device_fingerprint.hardware_id, other_lic.tier, other_lic.expires_at
            )
            new_lic = License(
                user_id=user.id,
                license_key=new_key,
                tier=other_lic.tier,
                hardware_id=body.device_fingerprint.hardware_id,
                expires_at=other_lic.expires_at,
                is_revoked=False,
            )
            db.add(new_lic)
            await db.commit()
            license_row = new_lic
            license_info = {
                "key": new_lic.license_key,
                "tier": new_lic.tier,
                "expires_at": new_lic.expires_at.isoformat(),
                "hardware_id": new_lic.hardware_id,
            }
            logger.info(
                f"[login] Auto-issued {new_lic.tier} license for account-level "
                f"entitlement on new device user={user.id} hw={body.device_fingerprint.hardware_id}"
            )

    # New device: email fires after user names/skips the device (update-device-name / skip-device-name)
    # Existing device that never got the email (pre-column devices): fire now on login
    if not is_new_device and not device.security_email_sent:
        device.security_email_sent = True
        await db.commit()
        all_dev_result = await db.execute(
            select(Device).where(Device.user_id == user.id).order_by(Device.last_seen.desc())
        )
        all_devs = all_dev_result.scalars().all()
        all_devices_list = [
            {
                "name": d.device_name or "Unnamed device",
                "cpu": d.cpu_model or "",
                "gpu": d.gpu_name or "",
                "ram_mb": d.ram_mb or 0,
                "last_ip": d.last_ip or "",
                "last_seen": d.last_seen.strftime("%d %b %Y") if d.last_seen else "",
                "is_new": str(d.id) == str(device.id),
            }
            for d in all_devs
        ]
        # Only send new device email if device name is already set.
        # If not set yet, update_device_name / skip_device_name will send it after the wizard step.
        if device.device_name:
            import asyncio as _asyncio
            _geo = await geolocate_ip(ip)
            _asyncio.create_task(send_new_device_email(
                to=user.email,
                name=user.name or "",
                device_name=device.device_name,
                ip=ip,
                cpu=device.cpu_model or "",
                gpu=device.gpu_name or "",
                ram_mb=device.ram_mb or 0,
                geo_city=_geo.get("city") or user.geo_city or "",
                geo_country=_geo.get("country_code") or user.geo_country or "",
                devices_used=devices_used,
                devices_limit=max_devices,
                all_devices=all_devices_list,
            ))

    # Discord #new-devices alert for new device logins
    if is_new_device:
        from ..discord import alert_new_device
        alert_new_device(
            user_id=str(user.id),
            device_name=body.device_info.device_name or "",
            ip=ip,
            country=user.geo_country or "",
        )

    # Debug log
    import logging as _logging
    _logging.getLogger("orieon").info(f"[login] user_id={user.id} is_new_device={is_new_device} device_name_set={bool(device.device_name)} -> returning is_new_device={is_new_device or not device.device_name}")
    return {
        "user_id": str(user.id),
        "name": user.name,
        "email": user.email,
        "token": session_token,
        "license": license_info,
        "has_license_on_other_device": has_license_on_other_device,
        "devices_used": devices_used,
        "devices_limit": max_devices,
        "member_since": user.created_at.isoformat() if user.created_at else "",
        "country": user.country or user.geo_country,
        "geo_city": user.geo_city,
        "login_ip": ip,
        "personality": user.personality or "friendly",
        "is_new_device": is_new_device or not device.device_name,
        "device_name_set": bool(device.device_name),
        "device_id": str(device.id),
        "free_trial_used": bool(user.free_trial_used),
        "benchmark_data": device.benchmark_data,
    }


class WebLoginRequest(BaseModel):
    email: EmailStr
    password: str


@router.post("/web-login")
async def web_login(body: WebLoginRequest, request: Request, db: AsyncSession = Depends(get_db)):
    """Web dashboard login — validates credentials only, no device registration."""
    from ..security import rate_store
    ip = get_client_ip(request)
    email_key = f"login-email:{body.email.lower()}"
    allowed, retry_after = rate_store.check(email_key, 5, 300)
    if not allowed:
        raise HTTPException(429, f"Too many login attempts. Please wait {retry_after} seconds.")

    result = await db.execute(select(User).where(User.email == body.email.lower()))
    user = result.scalar_one_or_none()
    if not user or not verify_password(body.password, user.password_hash):
        raise HTTPException(401, "Invalid email or password")
    if user.is_blocked:
        raise HTTPException(403, "Account is blocked. Contact support.")
    if not user.email_verified:
        raise HTTPException(403, "Email not verified. Check your inbox.")

    session_token = create_session_token(str(user.id))
    return {
        "token": session_token,
        "user_id": str(user.id),
        "name": user.name,
        "email": user.email,
        "member_since": user.created_at.isoformat() if user.created_at else "",
    }


@router.post("/verify-email")
async def verify_email(body: VerifyEmailRequest, request: Request, db: AsyncSession = Depends(get_db)):
    from ..security import rate_store
    ip = get_client_ip(request)

    # Per-email rate limit (configurable via env)
    email_key = f"verify:{body.email.lower()}"
    allowed, retry_after = rate_store.check(email_key, app_settings.RL_VERIFY_EMAIL_PER_EMAIL_MAX, app_settings.RL_VERIFY_EMAIL_PER_EMAIL_WINDOW)
    if not allowed:
        import asyncio
        asyncio.create_task(log_security_alert(
            alert_type="brute_force",
            severity="high",
            source_ip=ip,
            endpoint="/api/auth/verify-email",
            details=f"Verification code brute force on {body.email.lower()} — 5+ attempts in 10 min",
        ))
        raise HTTPException(429, f"Too many attempts. Try again in {retry_after} seconds.")

    result = await db.execute(select(User).where(User.email == body.email.lower()))
    user = result.scalar_one_or_none()
    if user is None:
        raise HTTPException(404, "User not found")

    if user.email_verified:
        return {"message": "Already verified"}

    # Check 10-minute expiry
    if user.verification_code_sent_at:
        age = (datetime.now(timezone.utc) - user.verification_code_sent_at).total_seconds()
        if age > 600:  # 10 minutes
            # Clear expired code so it can't be reused
            user.verification_code = None
            user.verification_code_sent_at = None
            await db.commit()
            raise HTTPException(400, "Verification code expired. Please request a new one.")

    import hmac as _hmac
    if not user.verification_code or not _hmac.compare_digest(user.verification_code, body.code):
        raise HTTPException(400, "Invalid verification code")

    user.email_verified = True
    user.verification_code = None
    user.verification_code_sent_at = None
    await db.commit()

    # Send welcome + trial activation email (fire-and-forget)
    import asyncio as _asyncio
    from ..email_service import send_welcome_trial_email
    from ..deps import get_free_trial_months as _get_trial_months
    lic = (await db.execute(
        select(License).where(License.user_id == user.id, License.is_revoked == False)
        .order_by(License.expires_at.desc())
    )).scalar_one_or_none()
    if lic:
        trial_months = await _get_trial_months(db)
        _asyncio.create_task(send_welcome_trial_email(
            user.email, user.name or "", trial_months, lic.expires_at.isoformat()
        ))

    return {"message": "Email verified successfully"}


class ResendVerificationRequest(BaseModel):
    email: EmailStr


@router.post("/resend-verification")
async def resend_verification(body: ResendVerificationRequest, request: Request, db: AsyncSession = Depends(get_db)):
    """Resend verification code to an unverified email."""
    ip = get_client_ip(request)
    email = body.email.lower().strip()

    user = (await db.execute(select(User).where(User.email == email))).scalar_one_or_none()
    if not user:
        # Don't reveal if email exists
        return {"message": "If the email exists, a new code has been sent."}

    if user.email_verified:
        return {"message": "Email is already verified."}

    # Generate new code — same format as signup (digits only)
    verification_code = "".join(secrets.choice(string.digits) for _ in range(app_settings.VERIFICATION_CODE_LENGTH))
    user.verification_code = verification_code
    user.verification_code_sent_at = datetime.now(timezone.utc)
    await db.commit()

    # Send email
    import asyncio
    asyncio.create_task(
        send_verification_email(user.email, verification_code, user.name or "")
    )

    return {"message": "If the email exists, a new code has been sent."}


class ResetPasswordRequest(BaseModel):
    token: str
    new_password: str


@router.post("/forgot-password")
async def forgot_password(
    body: ForgotPasswordRequest, db: AsyncSession = Depends(get_db)
):
    result = await db.execute(select(User).where(User.email == body.email.lower()))
    user = result.scalar_one_or_none()
    # Always return success (don't leak whether email exists)
    if user:
        # Clean up any other users' expired reset tokens while we're here (free housekeeping)
        await db.execute(
            select(User).where(
                User.reset_token != None,
                User.reset_token_expires_at < datetime.now(timezone.utc),
            )
        )
        from sqlalchemy import update as _upd
        await db.execute(
            _upd(User)
            .where(User.reset_token != None, User.reset_token_expires_at < datetime.now(timezone.utc))
            .values(reset_token=None, reset_token_expires_at=None)
        )

        # Generate a secure 64-char token (not brute-forceable) for final reset step
        token = secrets.token_urlsafe(48)
        user.reset_token = token
        user.reset_token_expires_at = datetime.now(timezone.utc) + timedelta(minutes=10)
        # Generate 6-digit OTP stored in verification_code for the account page flow
        otp = "".join(secrets.choice(string.digits) for _ in range(6))
        user.verification_code = otp
        user.verification_code_sent_at = datetime.now(timezone.utc)
        await db.commit()
        import asyncio

        # Send OTP email (account page flow) — also keep link for direct reset-page flow
        asyncio.create_task(send_password_reset_email(user.email, otp))
    return {"message": "If the email exists, a reset code has been sent"}


class VerifyResetCodeRequest(BaseModel):
    email: str
    code: str


@router.post("/verify-reset-code")
async def verify_reset_code(
    body: VerifyResetCodeRequest, db: AsyncSession = Depends(get_db)
):
    result = await db.execute(select(User).where(User.email == body.email.lower()))
    user = result.scalar_one_or_none()
    if user is None:
        raise HTTPException(400, "Invalid code")

    # Check expiry (10 minutes)
    if user.verification_code_sent_at:
        age = (datetime.now(timezone.utc) - user.verification_code_sent_at).total_seconds()
        if age > 600:
            user.verification_code = None
            user.verification_code_sent_at = None
            await db.commit()
            raise HTTPException(400, "Code expired. Please request a new one.")

    import hmac as _hmac
    if not user.verification_code or not _hmac.compare_digest(user.verification_code, body.code.strip()):
        raise HTTPException(400, "Invalid code")

    # Clear OTP — it's been consumed
    user.verification_code = None
    user.verification_code_sent_at = None
    await db.commit()

    # Return the reset token so the frontend can call /reset-password
    return {"token": user.reset_token}


@router.post("/reset-password")
async def reset_password(
    body: ResetPasswordRequest, request: Request, db: AsyncSession = Depends(get_db)
):
    from ..security import rate_store
    ip = get_client_ip(request)

    # Per-token rate limit
    reset_key = f"reset:{body.token[:16]}"
    allowed, retry_after = rate_store.check(reset_key, app_settings.RL_RESET_PASSWORD_PER_EMAIL_MAX, app_settings.RL_RESET_PASSWORD_PER_EMAIL_WINDOW)
    if not allowed:
        import asyncio
        asyncio.create_task(log_security_alert(
            alert_type="brute_force",
            severity="high",
            source_ip=ip,
            endpoint="/api/auth/reset-password",
            details=f"Reset token abuse — {app_settings.RL_RESET_PASSWORD_PER_EMAIL_MAX}+ attempts",
        ))
        raise HTTPException(429, f"Too many attempts. Try again in {retry_after} seconds.")

    # Find user by reset token
    result = await db.execute(select(User).where(User.reset_token == body.token))
    user = result.scalar_one_or_none()
    if user is None:
        raise HTTPException(400, "Invalid or expired reset link")

    # Check 10-minute expiry
    if user.reset_token_expires_at and datetime.now(timezone.utc) > user.reset_token_expires_at:
        user.reset_token = None
        user.reset_token_expires_at = None
        await db.commit()
        raise HTTPException(400, "Reset link expired. Please request a new one.")

    # Validate password strength
    if len(body.new_password) < app_settings.MIN_PASSWORD_LENGTH:
        raise HTTPException(422, f"Password must be at least {app_settings.MIN_PASSWORD_LENGTH} characters")
    if app_settings.REQUIRE_PASSWORD_UPPERCASE and not re.search(r'[A-Z]', body.new_password):
        raise HTTPException(422, "Password must contain at least one uppercase letter")
    if app_settings.REQUIRE_PASSWORD_LOWERCASE and not re.search(r'[a-z]', body.new_password):
        raise HTTPException(422, "Password must contain at least one lowercase letter")
    if app_settings.REQUIRE_PASSWORD_DIGIT and not re.search(r'[0-9]', body.new_password):
        raise HTTPException(422, "Password must contain at least one digit")
    if app_settings.REQUIRE_PASSWORD_SYMBOL and not re.search(r'[!@#$%^&*()_+\-=\[\]{}|;:\'",.<>?/\\`~]', body.new_password):
        raise HTTPException(422, "Password must contain at least one symbol (!@#$%^&*...)")

    user.password_hash = hash_password(body.new_password)
    user.reset_token = None
    user.reset_token_expires_at = None
    await db.commit()
    return {"message": "Password reset successfully"}


class UpdateDeviceNameRequest(BaseModel):
    device_id: str
    device_name: str


class SaveBenchmarkRequest(BaseModel):
    hardware_id: str
    benchmark_data: dict


@router.post("/save-benchmark")
async def save_benchmark(
    body: SaveBenchmarkRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Save full benchmark JSON blob to device record."""
    result = await db.execute(
        select(Device).where(
            Device.user_id == current_user.id,
            Device.hardware_id == body.hardware_id,
        )
    )
    device = result.scalar_one_or_none()
    if not device:
        raise HTTPException(404, "Device not found")

    # Keep a ROLLING HISTORY of the last 3 runs per device (for future ML training),
    # not just the latest. Stored as a JSON list; oldest dropped when over the cap.
    MAX_RUNS = 3
    run = dict(body.benchmark_data)
    run["recorded_at"] = datetime.now(timezone.utc).isoformat()
    existing = device.benchmark_data
    history = existing if isinstance(existing, list) else ([existing] if existing else [])
    history.append(run)
    device.benchmark_data = history[-MAX_RUNS:]
    device.benchmark_updated_at = datetime.now(timezone.utc)
    await db.commit()
    # Return model recommendation based on benchmark
    vram = body.benchmark_data.get("gpu_vram_mb", 0) or 0
    rtf_large = body.benchmark_data.get("whisper_large_rtf") or body.benchmark_data.get("large_rtf")
    if vram >= 5000 and (rtf_large is None or rtf_large <= 2.0):
        recommended = "whisper_large-v3-q5_0"
    else:
        recommended = "whisper_small"
    return {"ok": True, "recommended_model": recommended}


@router.get("/get-benchmark")
async def get_benchmark(
    hardware_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Retrieve stored benchmark data for a device. Returns null if none saved yet."""
    result = await db.execute(
        select(Device).where(
            Device.user_id == current_user.id,
            Device.hardware_id == hardware_id,
        )
    )
    device = result.scalar_one_or_none()
    if not device or not device.benchmark_data:
        return {"has_benchmark": False, "benchmark_data": None, "benchmark_updated_at": None}
    return {
        "has_benchmark": True,
        "benchmark_data": device.benchmark_data,
        "benchmark_updated_at": device.benchmark_updated_at.isoformat() if device.benchmark_updated_at else None,
    }


@router.post("/update-device-name")
async def update_device_name(
    body: UpdateDeviceNameRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    import uuid as _uuid
    result = await db.execute(
        select(Device).where(
            Device.id == _uuid.UUID(body.device_id),
            Device.user_id == current_user.id,
        )
    )
    device = result.scalar_one_or_none()
    if not device:
        raise HTTPException(404, "Device not found")

    # Enforce unique device name per user (case-insensitive)
    new_name = body.device_name.strip()[:100]
    if new_name:
        existing = await db.execute(
            select(Device).where(
                Device.user_id == current_user.id,
                Device.id != device.id,
                Device.device_name.ilike(new_name),
            )
        )
        if existing.scalar_one_or_none():
            raise HTTPException(409, "You already have a device with that name. Choose a unique name.")

    device.device_name = new_name
    await db.commit()

    # Send security email if not already sent for this device
    if not device.security_email_sent:
        device.security_email_sent = True
        await db.commit()
        from sqlalchemy import func as sql_func
        all_dev_result = await db.execute(
            select(Device).where(Device.user_id == current_user.id).order_by(Device.last_seen.desc())
        )
        all_devs = all_dev_result.scalars().all()
        devices_used = len(all_devs)
        max_devices = await get_max_devices(db)
        all_devices_list = [
            {
                "name": d.device_name or "Unnamed device",
                "cpu": d.cpu_model or "",
                "gpu": d.gpu_name or "",
                "ram_mb": d.ram_mb or 0,
                "last_ip": d.last_ip or "",
                "last_seen": d.last_seen.strftime("%d %b %Y") if d.last_seen else "",
                "is_new": str(d.id) == str(device.id),
            }
            for d in all_devs
        ]
        import asyncio
        _geo2 = await geolocate_ip(device.last_ip or "")
        asyncio.create_task(send_new_device_email(
            to=current_user.email,
            name=current_user.name or "",
            device_name=device.device_name,
            ip=device.last_ip or "",
            cpu=device.cpu_model or "",
            gpu=device.gpu_name or "",
            ram_mb=device.ram_mb or 0,
            geo_city=_geo2.get("city") or current_user.geo_city or "",
            geo_country=_geo2.get("country_code") or current_user.geo_country or "",
            devices_used=devices_used,
            devices_limit=max_devices,
            all_devices=all_devices_list,
        ))

    return {"ok": True}


class SkipDeviceNameRequest(BaseModel):
    device_id: str


@router.post("/skip-device-name")
async def skip_device_name(
    body: SkipDeviceNameRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Called when user skips device naming — still sends security email with 'My Device' as name."""
    import uuid as _uuid
    result = await db.execute(
        select(Device).where(
            Device.id == _uuid.UUID(body.device_id),
            Device.user_id == current_user.id,
        )
    )
    device = result.scalar_one_or_none()
    if not device:
        raise HTTPException(404, "Device not found")

    if not device.security_email_sent:
        device.security_email_sent = True
        await db.commit()
        all_dev_result = await db.execute(
            select(Device).where(Device.user_id == current_user.id).order_by(Device.last_seen.desc())
        )
        all_devs = all_dev_result.scalars().all()
        devices_used = len(all_devs)
        max_devices = await get_max_devices(db)
        all_devices_list = [
            {
                "name": d.device_name or "Unnamed device",
                "cpu": d.cpu_model or "",
                "gpu": d.gpu_name or "",
                "ram_mb": d.ram_mb or 0,
                "last_ip": d.last_ip or "",
                "last_seen": d.last_seen.strftime("%d %b %Y") if d.last_seen else "",
                "is_new": str(d.id) == str(device.id),
            }
            for d in all_devs
        ]
        import asyncio
        _geo3 = await geolocate_ip(device.last_ip or "")
        asyncio.create_task(send_new_device_email(
            to=current_user.email,
            name=current_user.name or "",
            device_name=device.device_name or "My Device",
            ip=device.last_ip or "",
            cpu=device.cpu_model or "",
            gpu=device.gpu_name or "",
            ram_mb=device.ram_mb or 0,
            geo_city=_geo3.get("city") or current_user.geo_city or "",
            geo_country=_geo3.get("country_code") or current_user.geo_country or "",
            devices_used=devices_used,
            devices_limit=max_devices,
            all_devices=all_devices_list,
        ))

    return {"ok": True}


class UpdateNameRequest(BaseModel):
    name: str


@router.get("/me")
async def get_me(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return current user profile info."""
    from sqlalchemy import func
    count_result = await db.execute(
        select(func.count()).select_from(Device).where(Device.user_id == current_user.id)
    )
    devices_used = count_result.scalar()
    max_devices = await get_max_devices(db)
    return {
        "name": current_user.name or "",
        "email": current_user.email,
        "member_since": current_user.created_at.isoformat() if current_user.created_at else "",
        "devices_used": devices_used,
        "devices_limit": max_devices,
    }


@router.post("/update-name")
async def update_name(
    body: UpdateNameRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Update the authenticated user's display name."""
    name = body.name.strip()
    if not name or len(name) > 100:
        raise HTTPException(422, "Name must be 1-100 characters")
    current_user.name = name
    await db.commit()
    return {"ok": True, "name": current_user.name}


class UpdatePersonalityRequest(BaseModel):
    personality: str


@router.post("/update-personality")
async def update_personality(
    body: UpdatePersonalityRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Update the authenticated user's personality preference."""
    from ..personality import VALID_PERSONALITIES
    if body.personality not in VALID_PERSONALITIES:
        raise HTTPException(422, f"Invalid personality. Choose from: {', '.join(VALID_PERSONALITIES)}")
    current_user.personality = body.personality
    await db.commit()
    return {"ok": True, "personality": current_user.personality}


class LicenseStatusRequest(BaseModel):
    hardware_id: str = ""


@router.post("/license-status")
async def get_license_status(
    body: LicenseStatusRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Returns the current user's active license tier and expiry. Used by plan step to skip plan selection."""
    from sqlalchemy import case as sa_case
    from ..license_utils import sign_license

    lic_result = await db.execute(
        select(License)
        .where(
            License.user_id == current_user.id,
            License.is_revoked == False,
        )
        .order_by(
            sa_case((License.tier != "free_trial", 0), else_=1),
            License.expires_at.desc(),
        )
        .limit(1)
    )
    lic = lic_result.scalar_one_or_none()

    if not lic:
        return {"tier": "free", "license_key": None, "expires_at": None, "days_left": None}

    now = datetime.now(timezone.utc)
    exp = lic.expires_at.replace(tzinfo=timezone.utc) if lic.expires_at and lic.expires_at.tzinfo is None else lic.expires_at
    if exp and exp < now:
        return {"tier": "free", "license_key": None, "expires_at": None, "days_left": None}

    days_left = (exp - now).days if exp else None

    # Re-sign license key with correct hardware_id if provided
    hw = body.hardware_id or lic.hardware_id or ""
    license_key = sign_license(str(current_user.id), hw, lic.tier, exp) if hw else lic.license_key

    return {
        "tier": lic.tier,
        "license_key": license_key,
        "expires_at": exp.isoformat() if exp else None,
        "days_left": max(0, days_left) if days_left is not None else None,
    }


@router.post("/models/key")
async def get_model_decryption_key(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return the AES key for decrypting whisper model files (.enc).

    Released ONLY to users with a valid, non-free, non-revoked, unexpired license
    (premium / enterprise / free_trial — the trial is full-Pro). Free tier → 403.
    The key lives in MODEL_AES_KEY (backend env); it is never embedded in the
    client binary. Clients cache it encrypted-at-rest for offline reuse.
    """
    from sqlalchemy import case as sa_case

    now = datetime.now(timezone.utc)
    lic = (await db.execute(
        select(License)
        .where(
            License.user_id == current_user.id,
            License.is_revoked == False,
            License.tier != "free",
            License.expires_at > now,
        )
        .order_by(
            sa_case((License.tier != "free_trial", 0), else_=1),
            License.expires_at.desc(),
        )
        .limit(1)
    )).scalar_one_or_none()

    if lic is None:
        raise HTTPException(403, "no_active_license")

    key = app_settings.MODEL_AES_KEY
    if not key:
        # Misconfiguration — fail closed, don't leak that the gate passed.
        raise HTTPException(503, "model_key_unavailable")

    return {"key": key, "tier": lic.tier}


@router.get("/notifications")
async def get_web_notifications(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return notifications for the web dashboard (auth token based, no hardware ID needed)."""
    from ..models import NotificationWebRead
    now = datetime.now(timezone.utc)
    q = select(Notification).where(
        (Notification.target == "all")
        | ((Notification.target == "specific_user") & (Notification.target_user_id == current_user.id))
    ).where(
        (Notification.expires_at == None) | (Notification.expires_at > now)
    ).where(
        (Notification.send_after == None) | (Notification.send_after <= now)
    ).order_by(Notification.created_at.desc()).limit(30)

    result = await db.execute(q)
    notifs = result.scalars().all()

    read_result = await db.execute(
        select(NotificationWebRead.notification_id).where(
            NotificationWebRead.user_id == current_user.id,
            NotificationWebRead.notification_id.in_([n.id for n in notifs]),
        )
    )
    read_ids = {str(r) for r in read_result.scalars().all()}

    return {"notifications": [
        {
            "id": str(n.id),
            "title": n.title,
            "message": n.message,
            "type": n.type,
            "created_at": n.created_at.isoformat() if n.created_at else None,
            "read": str(n.id) in read_ids,
        }
        for n in notifs
    ]}


class MarkWebNotifRequest(BaseModel):
    notification_ids: list[str]


@router.post("/notifications/mark-read")
async def mark_web_notifications_read(
    body: MarkWebNotifRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    from ..models import NotificationWebRead
    import uuid as _uuid
    for nid in body.notification_ids:
        try:
            uid = _uuid.UUID(nid)
        except ValueError:
            continue
        existing = await db.execute(
            select(NotificationWebRead).where(
                NotificationWebRead.user_id == current_user.id,
                NotificationWebRead.notification_id == uid,
            )
        )
        if not existing.scalar_one_or_none():
            db.add(NotificationWebRead(user_id=current_user.id, notification_id=uid))
    await db.commit()
    return {"ok": True}


@router.get("/reset-page")
async def reset_page(token: str, db: AsyncSession = Depends(get_db)):
    """Serve the password reset HTML page. Opened from the email link."""
    from fastapi.responses import HTMLResponse

    # Shared styles
    BASE_STYLE = """
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body { background: #0D1117; color: #F0F6FC; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; display: flex; flex-direction: column; align-items: center; justify-content: center; min-height: 100vh; }
    .bg-glow { position: fixed; top: -200px; right: -200px; width: 600px; height: 600px; border-radius: 50%; background: radial-gradient(circle, rgba(255,77,0,0.06) 0%, transparent 60%); filter: blur(80px); pointer-events: none; }
    .card { position: relative; max-width: 440px; width: 100%; margin: 20px; padding: 44px 36px; background: #161B22; border: 1px solid rgba(255,255,255,0.06); border-radius: 20px; box-shadow: 0 24px 80px rgba(0,0,0,0.5); }
    .logo { text-align: center; margin-bottom: 6px; }
    .logo span { font-size: 26px; font-weight: 800; background: linear-gradient(135deg, #FF4D00, #FF8C00); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
    .subtitle { text-align: center; color: rgba(240,246,252,0.4); font-size: 13px; margin-bottom: 32px; }
    .footer { text-align: center; color: rgba(240,246,252,0.15); font-size: 11px; margin-top: 24px; }
    """

    # Sanitize token to prevent XSS injection in HTML template
    if not re.match(r'^[A-Za-z0-9_\-\.]+$', token):
        return HTMLResponse("<h1>Invalid token</h1>", status_code=400)

    # Validate token
    result = await db.execute(select(User).where(User.reset_token == token))
    user = result.scalar_one_or_none()

    if not user or not user.reset_token_expires_at or datetime.now(timezone.utc) > user.reset_token_expires_at:
        return HTMLResponse(content=f"""
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Orieon - Link Expired</title>
  <style>
    {BASE_STYLE}
    .icon {{ width: 56px; height: 56px; margin: 0 auto 20px; border-radius: 50%; background: rgba(255,77,0,0.08); border: 1px solid rgba(255,77,0,0.15); display: flex; align-items: center; justify-content: center; }}
    .icon svg {{ width: 24px; height: 24px; color: #FF4D00; }}
    .msg {{ color: rgba(240,246,252,0.5); font-size: 14px; line-height: 1.7; text-align: center; }}
    .msg strong {{ color: rgba(240,246,252,0.7); }}
  </style>
</head>
<body>
  <div class="bg-glow"></div>
  <div class="card">
    <div class="logo"><span>Orieon</span></div>
    <p class="subtitle">Password Reset</p>
    <div class="icon">
      <svg fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M12 9v2m0 4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>
    </div>
    <p class="msg">This reset link has <strong>expired</strong> or is invalid.<br>Please open Orieon and request a new one.</p>
    <p class="footer">Links are valid for 10 minutes after being sent.</p>
  </div>
</body>
</html>""", status_code=200)

    min_len = app_settings.MIN_PASSWORD_LENGTH
    return HTMLResponse(content=f"""
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Orieon - Reset Password</title>
  <style>
    {BASE_STYLE}
    label {{ display: block; font-size: 12px; color: rgba(240,246,252,0.45); margin-bottom: 6px; font-weight: 600; letter-spacing: 0.03em; }}
    .input-wrap {{ position: relative; margin-bottom: 18px; }}
    input {{ width: 100%; padding: 13px 44px 13px 14px; background: #0D1117; border: 1px solid rgba(255,255,255,0.06); border-radius: 12px; color: #F0F6FC; font-size: 14px; outline: none; transition: border 0.2s; }}
    input:focus {{ border-color: rgba(255,77,0,0.35); }}
    input::placeholder {{ color: rgba(240,246,252,0.2); }}
    .toggle-pw {{ position: absolute; right: 12px; top: 50%; transform: translateY(-50%); background: none; border: none; color: rgba(240,246,252,0.2); cursor: pointer; padding: 4px; }}
    .toggle-pw:hover {{ color: rgba(240,246,252,0.5); }}
    .strength {{ display: flex; gap: 4px; margin: -10px 0 18px 0; }}
    .strength-bar {{ flex: 1; height: 3px; border-radius: 2px; background: rgba(255,255,255,0.06); transition: background 0.3s; }}
    .strength-bar.s1 {{ background: #ff4444; }}
    .strength-bar.s2 {{ background: #ff8800; }}
    .strength-bar.s3 {{ background: #ffbb00; }}
    .strength-bar.s4 {{ background: #88cc00; }}
    .strength-bar.s5 {{ background: #00cc66; }}
    .strength-label {{ font-size: 11px; color: rgba(240,246,252,0.3); margin: -14px 0 18px 2px; transition: color 0.3s; }}
    .requirements {{ display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 20px; }}
    .req {{ font-size: 11px; padding: 4px 10px; border-radius: 6px; background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.04); color: rgba(240,246,252,0.25); transition: all 0.2s; }}
    .req.met {{ background: rgba(255,77,0,0.06); border-color: rgba(255,77,0,0.15); color: #FF8C00; }}
    .btn {{ width: 100%; padding: 14px; background: linear-gradient(135deg, #FF4D00, #FF7700, #FF8C00); color: #fff; border: none; border-radius: 12px; font-size: 14px; font-weight: 700; cursor: pointer; transition: all 0.2s; box-shadow: 0 4px 20px rgba(255,77,0,0.25); }}
    .btn:hover {{ box-shadow: 0 6px 28px rgba(255,77,0,0.35); transform: translateY(-1px); }}
    .btn:disabled {{ opacity: 0.35; cursor: not-allowed; transform: none; box-shadow: none; }}
    .error {{ background: rgba(255,60,60,0.08); border: 1px solid rgba(255,60,60,0.15); color: #ff6b6b; padding: 11px 14px; border-radius: 10px; font-size: 12px; margin-bottom: 18px; display: none; }}
    .timer {{ text-align: center; color: rgba(240,246,252,0.2); font-size: 11px; margin-top: 18px; }}
    .timer strong {{ color: rgba(255,140,0,0.5); }}

    /* Success state */
    .success-view {{ display: none; text-align: center; }}
    .check-circle {{ width: 72px; height: 72px; margin: 0 auto 20px; border-radius: 50%; background: rgba(255,77,0,0.08); border: 2px solid rgba(255,77,0,0.2); display: flex; align-items: center; justify-content: center; animation: pulse-in 0.5s ease-out; }}
    .check-circle svg {{ width: 32px; height: 32px; color: #FF4D00; animation: check-draw 0.4s ease-out 0.2s both; }}
    @keyframes pulse-in {{ 0% {{ transform: scale(0.5); opacity: 0; }} 100% {{ transform: scale(1); opacity: 1; }} }}
    @keyframes check-draw {{ 0% {{ opacity: 0; transform: scale(0.5); }} 100% {{ opacity: 1; transform: scale(1); }} }}
    .success-title {{ font-size: 20px; font-weight: 700; color: #F0F6FC; margin-bottom: 8px; }}
    .success-msg {{ font-size: 13px; color: rgba(240,246,252,0.45); line-height: 1.6; margin-bottom: 28px; }}
    .success-msg strong {{ color: rgba(255,140,0,0.8); }}
    .divider {{ width: 60px; height: 2px; background: linear-gradient(90deg, #FF4D00, #FF8C00); border-radius: 1px; margin: 0 auto 20px; }}
    .close-hint {{ font-size: 12px; color: rgba(240,246,252,0.2); }}
  </style>
</head>
<body>
  <div class="bg-glow"></div>
  <div class="card">
    <div class="logo"><span>Orieon</span></div>
    <p class="subtitle">Create a new password for your account</p>

    <!-- Form -->
    <div id="form-view">
      <div id="error" class="error"></div>

      <label>New Password</label>
      <div class="input-wrap">
        <input type="password" id="pw1" placeholder="Enter new password" autocomplete="new-password" oninput="checkStrength()" />
        <button type="button" class="toggle-pw" onclick="toggleVis('pw1', this)">
          <svg width="16" height="16" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"/><path stroke-linecap="round" stroke-linejoin="round" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z"/></svg>
        </button>
      </div>
      <div class="strength"><div class="strength-bar" id="sb1"></div><div class="strength-bar" id="sb2"></div><div class="strength-bar" id="sb3"></div><div class="strength-bar" id="sb4"></div><div class="strength-bar" id="sb5"></div></div>
      <div class="strength-label" id="strength-label"></div>

      <div class="requirements">
        <span class="req" id="req-len">{min_len}+ chars</span>
        <span class="req" id="req-upper">A-Z</span>
        <span class="req" id="req-lower">a-z</span>
        <span class="req" id="req-digit">0-9</span>
        <span class="req" id="req-symbol">!@#$</span>
      </div>

      <label>Confirm Password</label>
      <div class="input-wrap">
        <input type="password" id="pw2" placeholder="Re-enter password" autocomplete="new-password" />
        <button type="button" class="toggle-pw" onclick="toggleVis('pw2', this)">
          <svg width="16" height="16" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"/><path stroke-linecap="round" stroke-linejoin="round" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z"/></svg>
        </button>
      </div>

      <button class="btn" id="submit-btn" onclick="handleSubmit()">Reset Password</button>
      <div class="timer">This link expires in <strong>10 minutes</strong></div>
    </div>

    <!-- Success -->
    <div class="success-view" id="success-view">
      <div class="check-circle">
        <svg fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7"/></svg>
      </div>
      <div class="success-title">Password Updated</div>
      <div class="divider"></div>
      <p class="success-msg">
        Your password has been reset successfully.<br>
        Head back to <strong>Orieon</strong> and login with your new password.
      </p>
      <p class="close-hint">You can close this tab now.</p>
    </div>
  </div>
  <p class="footer" style="margin-top: 20px;">Orieon &middot; On-device subtitles & translation</p>

  <script>
    const TOKEN = "{token}";
    const MIN_LEN = {min_len};
    const API = window.location.origin + "/api/auth/reset-password";

    function toggleVis(id, btn) {{
      const inp = document.getElementById(id);
      const isPassword = inp.type === "password";
      inp.type = isPassword ? "text" : "password";
      btn.style.color = isPassword ? "rgba(255,140,0,0.6)" : "rgba(240,246,252,0.2)";
    }}

    function checkStrength() {{
      const pw = document.getElementById("pw1").value;
      let score = 0;
      const hasLen = pw.length >= MIN_LEN;
      const hasUpper = /[A-Z]/.test(pw);
      const hasLower = /[a-z]/.test(pw);
      const hasDigit = /[0-9]/.test(pw);
      const hasSymbol = /[!@#$%^&*()_+\\-=\\[\\]{{}};:'",.<>?/\\\\`~]/.test(pw);

      if (hasLen) score++;
      if (hasUpper) score++;
      if (hasLower) score++;
      if (hasDigit) score++;
      if (hasSymbol) score++;

      document.getElementById("req-len").className = "req" + (hasLen ? " met" : "");
      document.getElementById("req-upper").className = "req" + (hasUpper ? " met" : "");
      document.getElementById("req-lower").className = "req" + (hasLower ? " met" : "");
      document.getElementById("req-digit").className = "req" + (hasDigit ? " met" : "");
      document.getElementById("req-symbol").className = "req" + (hasSymbol ? " met" : "");

      for (let i = 1; i <= 5; i++) {{
        document.getElementById("sb" + i).className = "strength-bar" + (i <= score ? " s" + score : "");
      }}

      const labels = ["", "Very weak", "Weak", "Fair", "Good", "Strong"];
      const colors = ["", "#ff4444", "#ff8800", "#ffbb00", "#88cc00", "#00cc66"];
      const el = document.getElementById("strength-label");
      el.textContent = pw.length > 0 ? labels[score] : "";
      el.style.color = colors[score] || "rgba(240,246,252,0.3)";
    }}

    async function handleSubmit() {{
      const pw1 = document.getElementById("pw1").value;
      const pw2 = document.getElementById("pw2").value;
      const btn = document.getElementById("submit-btn");
      hide("error");

      if (pw1.length < MIN_LEN) return showErr("Password must be at least " + MIN_LEN + " characters");
      if (!/[A-Z]/.test(pw1)) return showErr("Must contain an uppercase letter");
      if (!/[a-z]/.test(pw1)) return showErr("Must contain a lowercase letter");
      if (!/[0-9]/.test(pw1)) return showErr("Must contain a digit");
      if (!/[!@#$%^&*()_+\\-=\\[\\]{{}};:'",.<>?/\\\\`~]/.test(pw1)) return showErr("Must contain a symbol");
      if (pw1 !== pw2) return showErr("Passwords don't match");

      btn.disabled = true;
      btn.textContent = "Resetting...";

      try {{
        const res = await fetch(API, {{
          method: "POST",
          headers: {{ "Content-Type": "application/json" }},
          body: JSON.stringify({{ token: TOKEN, new_password: pw1 }}),
        }});
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || "Reset failed");
        window.location.href = "/api/auth/reset-done";
      }} catch (e) {{
        showErr(e.message);
        btn.disabled = false;
        btn.textContent = "Reset Password";
      }}
    }}

    function showErr(msg) {{
      const el = document.getElementById("error");
      el.textContent = msg;
      el.style.display = "block";
    }}
    function hide(id) {{ document.getElementById(id).style.display = "none"; }}

    document.getElementById("pw2").addEventListener("keydown", e => {{ if (e.key === "Enter") handleSubmit(); }});
  </script>
</body>
</html>""", status_code=200)


@router.get("/reset-done")
async def reset_done():
    """Post-reset humor page with redirect back to the app."""
    from fastapi.responses import HTMLResponse

    return HTMLResponse(content="""
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Orieon - Password Reset Done</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body { background: #0D1117; color: #F0F6FC; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; display: flex; flex-direction: column; align-items: center; justify-content: center; min-height: 100vh; overflow: hidden; }
    .bg-glow { position: fixed; top: -200px; right: -200px; width: 600px; height: 600px; border-radius: 50%; background: radial-gradient(circle, rgba(255,77,0,0.06) 0%, transparent 60%); filter: blur(80px); pointer-events: none; }
    .bg-glow-2 { position: fixed; bottom: -300px; left: -200px; width: 500px; height: 500px; border-radius: 50%; background: radial-gradient(circle, rgba(255,140,0,0.04) 0%, transparent 60%); filter: blur(80px); pointer-events: none; }
    .card { position: relative; max-width: 460px; width: 100%; margin: 20px; padding: 48px 40px; background: #161B22; border: 1px solid rgba(255,255,255,0.06); border-radius: 20px; box-shadow: 0 24px 80px rgba(0,0,0,0.5); text-align: center; }
    .logo span { font-size: 26px; font-weight: 800; background: linear-gradient(135deg, #FF4D00, #FF8C00); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
    .check-wrap { margin: 24px auto; width: 80px; height: 80px; position: relative; }
    .check-circle { width: 80px; height: 80px; border-radius: 50%; background: rgba(255,77,0,0.06); border: 2px solid rgba(255,77,0,0.2); display: flex; align-items: center; justify-content: center; animation: pop-in 0.5s cubic-bezier(0.175, 0.885, 0.32, 1.275); }
    .check-circle svg { width: 36px; height: 36px; color: #FF4D00; }
    @keyframes pop-in { 0% { transform: scale(0); opacity: 0; } 100% { transform: scale(1); opacity: 1; } }
    .confetti { position: absolute; width: 6px; height: 6px; border-radius: 1px; animation: confetti-fall 1.5s ease-out forwards; opacity: 0; }
    @keyframes confetti-fall { 0% { transform: translateY(0) rotate(0deg); opacity: 1; } 100% { transform: translateY(120px) rotate(720deg); opacity: 0; } }
    .title { font-size: 22px; font-weight: 700; margin-bottom: 12px; animation: fade-up 0.5s 0.3s both; }
    .divider { width: 60px; height: 2px; background: linear-gradient(90deg, #FF4D00, #FF8C00); border-radius: 1px; margin: 0 auto 20px; animation: fade-up 0.5s 0.4s both; }
    @keyframes fade-up { 0% { opacity: 0; transform: translateY(10px); } 100% { opacity: 1; transform: translateY(0); } }
    .humor { animation: fade-up 0.6s 0.5s both; margin-bottom: 28px; }
    .humor .q { font-size: 14px; color: rgba(240,246,252,0.5); margin-bottom: 16px; line-height: 1.6; }
    .humor .q strong { color: rgba(240,246,252,0.75); }
    .yes-btn { display: inline-block; padding: 10px 28px; background: rgba(255,77,0,0.08); border: 1px solid rgba(255,77,0,0.2); border-radius: 10px; color: #FF8C00; font-size: 13px; font-weight: 600; cursor: pointer; transition: all 0.2s; }
    .yes-btn:hover { background: rgba(255,77,0,0.12); border-color: rgba(255,77,0,0.3); }
    .reveal { display: none; animation: fade-up 0.4s both; margin-bottom: 28px; }
    .reveal .nope { font-size: 28px; margin-bottom: 14px; letter-spacing: 1px; color: rgba(240,246,252,0.7); }
    .reveal .msg { font-size: 13px; color: rgba(240,246,252,0.4); line-height: 1.7; }
    .reveal .msg strong { color: rgba(255,140,0,0.7); }
    .back-btn { display: none; width: 100%; padding: 14px; background: linear-gradient(135deg, #FF4D00, #FF7700, #FF8C00); color: #fff; border: none; border-radius: 12px; font-size: 14px; font-weight: 700; cursor: pointer; transition: all 0.2s; box-shadow: 0 4px 20px rgba(255,77,0,0.25); animation: fade-up 0.4s 0.2s both; }
    .back-btn:hover { box-shadow: 0 6px 28px rgba(255,77,0,0.35); transform: translateY(-1px); }
    .footer { color: rgba(240,246,252,0.12); font-size: 11px; margin-top: 24px; animation: fade-up 0.5s 0.8s both; }
  </style>
</head>
<body>
  <div class="bg-glow"></div>
  <div class="bg-glow-2"></div>

  <div class="card">
    <div class="logo"><span>Orieon</span></div>

    <div class="check-wrap" id="check-wrap">
      <div class="check-circle">
        <svg fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7"/></svg>
      </div>
    </div>

    <div class="title">Password Updated</div>
    <div class="divider"></div>

    <div class="humor" id="humor">
      <p class="q">Your password has been changed successfully.<br><strong>Wanna see it?</strong></p>
      <button class="yes-btn" onclick="showReveal()">Yeah, show me!</button>
    </div>

    <div class="reveal" id="reveal">
      <div class="nope">nice try though</div>
      <p class="msg">
        We don't store your password. Not even we can see it.<br>
        That's the whole point.<br><br>
        Now head back to <strong>Orieon</strong> and login<br>with your shiny new password.
      </p>
    </div>

    <button class="back-btn" id="back-btn" onclick="goBack()">Back to Orieon</button>
  </div>

  <p class="footer">Orieon &middot; Your password is safe with us. Actually, it's safe FROM us.</p>

  <script>
    setTimeout(() => {
      const wrap = document.getElementById("check-wrap");
      const colors = ["#FF4D00", "#FF8C00", "#FFB347", "#FF6B35", "#FFA500"];
      for (let i = 0; i < 20; i++) {
        const c = document.createElement("div");
        c.className = "confetti";
        c.style.background = colors[Math.floor(Math.random() * colors.length)];
        c.style.left = (30 + Math.random() * 20) + "px";
        c.style.top = (30 + Math.random() * 20) + "px";
        c.style.animationDelay = (Math.random() * 0.5) + "s";
        c.style.transform = "rotate(" + (Math.random() * 360) + "deg)";
        wrap.appendChild(c);
      }
    }, 400);

    function showReveal() {
      document.getElementById("humor").style.display = "none";
      document.getElementById("reveal").style.display = "block";
      document.getElementById("back-btn").style.display = "block";
    }

    function goBack() {
      // Try custom protocol to open Orieon app directly
      window.location.href = "orieon://login";
      // If no handler registered, fallback after 2s
      setTimeout(() => {
        document.getElementById("back-btn").textContent = "Close this tab and open Orieon";
        document.getElementById("back-btn").style.background = "rgba(255,255,255,0.04)";
        document.getElementById("back-btn").style.boxShadow = "none";
        document.getElementById("back-btn").style.cursor = "default";
        document.getElementById("back-btn").onclick = null;
      }, 2000);
    }
  </script>
</body>
</html>""", status_code=200)


@router.get("/account")
async def account_page():
    """Secure account page — 3 steps: send code → verify → new password."""
    from fastapi.responses import HTMLResponse
    return HTMLResponse(content=r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Orieon — Secure Account</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: #0D1117; color: #F0F6FC;
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
      min-height: 100vh; display: flex; flex-direction: column;
      align-items: center; justify-content: center; padding: 24px 16px;
    }
    .glow {
      position: fixed; top: -200px; left: 50%; transform: translateX(-50%);
      width: 700px; height: 500px; border-radius: 50%;
      background: radial-gradient(circle, rgba(255,77,0,0.07) 0%, transparent 65%);
      filter: blur(80px); pointer-events: none;
    }
    .card {
      width: 100%; max-width: 420px;
      background: #0F1419; border: 1px solid rgba(255,255,255,0.06);
      border-radius: 20px; overflow: hidden;
      box-shadow: 0 24px 80px rgba(0,0,0,0.5); position: relative; z-index: 1;
    }
    .card-top { height: 3px; background: linear-gradient(90deg, #FF4D00, #FF8C00); }
    .card-body { padding: 32px 28px; }
    .logo { display: flex; align-items: center; gap: 10px; margin-bottom: 24px; }
    .logo-icon {
      width: 30px; height: 30px; border-radius: 8px;
      background: rgba(255,77,0,0.12); border: 1px solid rgba(255,77,0,0.2);
      display: flex; align-items: center; justify-content: center; font-size: 14px;
    }
    .logo-name { font-size: 17px; font-weight: 700; }

    /* Steps indicator */
    .steps { display: flex; align-items: center; gap: 0; margin-bottom: 28px; }
    .step-dot {
      width: 28px; height: 28px; border-radius: 50%; display: flex; align-items: center;
      justify-content: center; font-size: 11px; font-weight: 700; flex-shrink: 0;
      border: 2px solid rgba(255,255,255,0.08); color: rgba(255,255,255,0.2);
      background: transparent; transition: all .3s;
    }
    .step-dot.active { border-color: #FF4D00; color: #FF4D00; background: rgba(255,77,0,0.08); }
    .step-dot.done { border-color: #FF4D00; background: #FF4D00; color: #fff; }
    .step-line { flex: 1; height: 2px; background: rgba(255,255,255,0.06); margin: 0 6px; transition: background .3s; }
    .step-line.done { background: rgba(255,77,0,0.4); }
    .step-label { font-size: 10px; color: rgba(255,255,255,0.2); text-align: center; margin-top: 4px; white-space: nowrap; }

    h2 { font-size: 19px; font-weight: 700; margin-bottom: 6px; }
    .sub { font-size: 13px; color: rgba(240,246,252,0.35); margin-bottom: 22px; line-height: 1.5; }
    .label { font-size: 11px; font-weight: 600; color: rgba(240,246,252,0.3); text-transform: uppercase; letter-spacing: .06em; margin-bottom: 6px; display: block; }
    input {
      width: 100%; padding: 12px 14px;
      background: #0D1117; border: 1px solid rgba(255,255,255,0.07);
      border-radius: 10px; color: #F0F6FC; font-size: 14px; outline: none;
      transition: border-color .2s; margin-bottom: 16px;
    }
    input:focus { border-color: rgba(255,77,0,0.4); }
    input::placeholder { color: rgba(240,246,252,0.15); }
    .input-row { position: relative; }
    .eye-btn {
      position: absolute; right: 12px; top: 12px;
      background: none; border: none; cursor: pointer;
      color: rgba(240,246,252,0.2); padding: 2px; font-size: 16px; line-height: 1;
    }
    .eye-btn:hover { color: rgba(240,246,252,0.5); }
    .btn {
      width: 100%; padding: 13px;
      background: linear-gradient(135deg, #FF4D00, #FF7700);
      color: #fff; border: none; border-radius: 10px;
      font-size: 14px; font-weight: 700; cursor: pointer;
      transition: all .2s; box-shadow: 0 4px 20px rgba(255,77,0,0.25); margin-top: 4px;
    }
    .btn:hover:not(:disabled) { transform: translateY(-1px); box-shadow: 0 6px 28px rgba(255,77,0,0.35); }
    .btn:disabled { opacity: .4; cursor: not-allowed; transform: none; box-shadow: none; }
    .err {
      background: rgba(255,60,60,0.08); border: 1px solid rgba(255,60,60,0.15);
      color: #ff7070; padding: 10px 13px; border-radius: 8px;
      font-size: 12px; margin-bottom: 14px; display: none;
    }
    .otp-wrap { display: flex; gap: 8px; margin-bottom: 16px; }
    .otp-wrap input {
      flex: 1; text-align: center; font-size: 20px; font-weight: 700;
      letter-spacing: .05em; padding: 12px 4px; margin-bottom: 0;
    }
    .resend { font-size: 12px; color: rgba(240,246,252,0.25); text-align: center; margin-top: 12px; }
    .resend a { color: #FF4D00; cursor: pointer; text-decoration: none; }
    .strength { height: 3px; border-radius: 2px; background: rgba(255,255,255,0.06); margin: -12px 0 16px; overflow: hidden; }
    .strength-bar { height: 100%; width: 0; border-radius: 2px; transition: all .3s; }
    .req-list { display: flex; flex-wrap: wrap; gap: 5px; margin-bottom: 16px; }
    .req { font-size: 10px; padding: 3px 8px; border-radius: 5px; background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.05); color: rgba(240,246,252,0.2); transition: all .2s; }
    .req.met { background: rgba(255,77,0,0.07); border-color: rgba(255,77,0,0.2); color: rgba(255,140,0,0.8); }

    /* Success */
    .success-view { display: none; text-align: center; }
    .check-ring {
      width: 64px; height: 64px; border-radius: 50%; margin: 0 auto 16px;
      background: rgba(255,77,0,0.08); border: 2px solid rgba(255,77,0,0.25);
      display: flex; align-items: center; justify-content: center;
    }
    .check-ring svg { width: 28px; height: 28px; stroke: #FF4D00; }
    footer { margin-top: 20px; font-size: 11px; color: rgba(240,246,252,0.12); text-align: center; }
    footer a { color: rgba(255,140,0,0.35); text-decoration: none; }
    .view { display: none; }
    .view.active { display: block; }
  </style>
</head>
<body>
  <div class="glow"></div>
  <div class="card">
    <div class="card-top"></div>
    <div class="card-body">

      <div class="logo">
        <div class="logo-icon">&#128274;</div>
        <span class="logo-name">Orieon</span>
      </div>

      <!-- Step indicator -->
      <div>
        <div class="steps">
          <div class="step-dot active" id="dot1">1</div>
          <div class="step-line" id="line1"></div>
          <div class="step-dot" id="dot2">2</div>
          <div class="step-line" id="line2"></div>
          <div class="step-dot" id="dot3">3</div>
        </div>
        <div style="display:flex;justify-content:space-between;margin-bottom:24px;">
          <span class="step-label" style="color:rgba(240,246,252,0.4);">Email</span>
          <span class="step-label">Verify code</span>
          <span class="step-label">New password</span>
        </div>
      </div>

      <!-- Step 1: Email -->
      <div class="view active" id="step1">
        <h2>Secure your account</h2>
        <p class="sub">Enter your email. We'll send a 6-digit verification code — only the account owner can proceed.</p>
        <label class="label">Email address</label>
        <input type="email" id="email-input" placeholder="you@example.com" autocomplete="email" />
        <div class="err" id="err1"></div>
        <button class="btn" id="btn1" onclick="sendCode()">Send Verification Code</button>
      </div>

      <!-- Step 2: OTP -->
      <div class="view" id="step2">
        <h2>Check your email</h2>
        <p class="sub" id="otp-sub">Enter the 6-digit code sent to your email. Expires in 10 minutes.</p>
        <label class="label">Verification code</label>
        <div class="otp-wrap">
          <input type="text" inputmode="numeric" maxlength="1" class="otp-box" id="o0" />
          <input type="text" inputmode="numeric" maxlength="1" class="otp-box" id="o1" />
          <input type="text" inputmode="numeric" maxlength="1" class="otp-box" id="o2" />
          <input type="text" inputmode="numeric" maxlength="1" class="otp-box" id="o3" />
          <input type="text" inputmode="numeric" maxlength="1" class="otp-box" id="o4" />
          <input type="text" inputmode="numeric" maxlength="1" class="otp-box" id="o5" />
        </div>
        <div class="err" id="err2"></div>
        <button class="btn" id="btn2" onclick="verifyCode()">Verify Code</button>
        <p class="resend">Didn't receive it? <a onclick="resendCode()">Resend code</a></p>
      </div>

      <!-- Step 3: New password -->
      <div class="view" id="step3">
        <h2>Set new password</h2>
        <p class="sub">Choose a strong password. You'll use this to sign into Orieon.</p>
        <label class="label">New password</label>
        <div class="input-row">
          <input type="password" id="pw1" placeholder="New password" oninput="checkStrength()" />
          <button class="eye-btn" onclick="toggleVis('pw1',this)" type="button">&#128065;</button>
        </div>
        <div class="strength"><div class="strength-bar" id="sbar"></div></div>
        <div class="req-list">
          <span class="req" id="r-len">8+ chars</span>
          <span class="req" id="r-up">Uppercase</span>
          <span class="req" id="r-low">Lowercase</span>
          <span class="req" id="r-num">Number</span>
          <span class="req" id="r-sym">Symbol</span>
        </div>
        <label class="label">Confirm password</label>
        <div class="input-row">
          <input type="password" id="pw2" placeholder="Confirm password" />
          <button class="eye-btn" onclick="toggleVis('pw2',this)" type="button">&#128065;</button>
        </div>
        <div class="err" id="err3"></div>
        <button class="btn" id="btn3" onclick="submitPassword()">Update Password</button>
      </div>

      <!-- Success -->
      <div class="success-view" id="success-view">
        <div class="check-ring">
          <svg fill="none" viewBox="0 0 24 24" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7"/></svg>
        </div>
        <h2 style="margin-bottom:8px;">Password updated</h2>
        <p style="font-size:13px;color:rgba(240,246,252,0.35);line-height:1.6;">
          Your password has been changed successfully.<br>
          Open Orieon and sign in with your new password.
        </p>
      </div>

    </div>
  </div>
  <footer>Orieon &middot; Account Security &middot; <a href="mailto:support@orieon.in">support@orieon.in</a></footer>

  <script>
    const params = new URLSearchParams(location.search);
    if (params.get('email')) document.getElementById('email-input').value = decodeURIComponent(params.get('email'));

    let _email = '', _token = '';

    function goStep(n) {
      document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
      document.getElementById('step' + n)?.classList.add('active');
      // Update dots
      for (let i = 1; i <= 3; i++) {
        const dot = document.getElementById('dot' + i);
        dot.classList.remove('active','done');
        if (i < n) dot.classList.add('done'), dot.innerHTML = '&#10003;';
        else if (i === n) dot.classList.add('active'), dot.innerHTML = i;
        else dot.innerHTML = i;
      }
      for (let i = 1; i <= 2; i++) {
        const line = document.getElementById('line' + i);
        line.classList.toggle('done', i < n);
      }
    }

    function showErr(id, msg) {
      const el = document.getElementById(id);
      el.textContent = msg; el.style.display = 'block';
    }
    function clearErr(id) { document.getElementById(id).style.display = 'none'; }

    async function sendCode() {
      clearErr('err1');
      _email = document.getElementById('email-input').value.trim();
      if (!_email || !_email.includes('@')) return showErr('err1', 'Enter a valid email address.');
      const btn = document.getElementById('btn1');
      btn.disabled = true; btn.textContent = 'Sending…';
      try {
        const res = await fetch('/api/auth/forgot-password', {
          method: 'POST', headers: {'Content-Type':'application/json'},
          body: JSON.stringify({ email: _email }),
        });
        if (!res.ok) throw new Error();
        document.getElementById('otp-sub').textContent = `Code sent to ${_email}. Expires in 10 minutes.`;
        goStep(2);
        setTimeout(() => document.getElementById('o0')?.focus(), 100);
      } catch {
        showErr('err1', 'Something went wrong. Please try again.');
        btn.disabled = false; btn.textContent = 'Send Verification Code';
      }
    }

    // OTP box auto-advance
    document.querySelectorAll('.otp-box').forEach((box, i) => {
      box.addEventListener('input', () => {
        box.value = box.value.replace(/\D/g,'').slice(-1);
        if (box.value && i < 5) document.getElementById('o'+(i+1)).focus();
        if (getOTP().length === 6) verifyCode();
      });
      box.addEventListener('keydown', e => {
        if (e.key === 'Backspace' && !box.value && i > 0) document.getElementById('o'+(i-1)).focus();
      });
    });

    function getOTP() { return [0,1,2,3,4,5].map(i => document.getElementById('o'+i).value).join(''); }

    async function verifyCode() {
      clearErr('err2');
      const code = getOTP();
      if (code.length !== 6) return showErr('err2', 'Enter the 6-digit code from your email.');
      const btn = document.getElementById('btn2');
      btn.disabled = true; btn.textContent = 'Verifying…';
      try {
        const res = await fetch('/api/auth/verify-reset-code', {
          method: 'POST', headers: {'Content-Type':'application/json'},
          body: JSON.stringify({ email: _email, code }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || 'Invalid code');
        _token = data.token;
        goStep(3);
      } catch(e) {
        showErr('err2', e.message || 'Invalid or expired code. Try again.');
        btn.disabled = false; btn.textContent = 'Verify Code';
      }
    }

    async function resendCode() {
      clearErr('err2');
      [0,1,2,3,4,5].forEach(i => document.getElementById('o'+i).value = '');
      await sendCode();
      goStep(2);
    }

    function toggleVis(id, btn) {
      const inp = document.getElementById(id);
      inp.type = inp.type === 'password' ? 'text' : 'password';
    }

    function checkStrength() {
      const pw = document.getElementById('pw1').value;
      const checks = {
        'r-len': pw.length >= 8,
        'r-up': /[A-Z]/.test(pw),
        'r-low': /[a-z]/.test(pw),
        'r-num': /[0-9]/.test(pw),
        'r-sym': /[!@#$%^&*()_+\-=\[\];:'",.<>?/\\`~]/.test(pw),
      };
      const score = Object.values(checks).filter(Boolean).length;
      Object.entries(checks).forEach(([id, met]) => document.getElementById(id).classList.toggle('met', met));
      const bar = document.getElementById('sbar');
      const colors = ['','#ff4444','#ff7700','#ffaa00','#88cc00','#44bb44'];
      bar.style.width = (score * 20) + '%';
      bar.style.background = colors[score] || '';
    }

    async function submitPassword() {
      clearErr('err3');
      const pw1 = document.getElementById('pw1').value;
      const pw2 = document.getElementById('pw2').value;
      if (pw1.length < 8) return showErr('err3', 'Password must be at least 8 characters.');
      if (pw1 !== pw2) return showErr('err3', 'Passwords do not match.');
      const btn = document.getElementById('btn3');
      btn.disabled = true; btn.textContent = 'Updating…';
      try {
        const res = await fetch('/api/auth/reset-password', {
          method: 'POST', headers: {'Content-Type':'application/json'},
          body: JSON.stringify({ token: _token, new_password: pw1 }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || 'Failed');
        document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
        document.getElementById('success-view').style.display = 'block';
        document.querySelectorAll('.steps,.step-label').forEach(e => e.style.display='none');
      } catch(e) {
        showErr('err3', e.message || 'Something went wrong. The link may have expired.');
        btn.disabled = false; btn.textContent = 'Update Password';
      }
    }
  </script>
</body>
</html>""", status_code=200)


@router.get("/devices")
async def list_devices(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List all registered devices for the current user."""
    result = await db.execute(
        select(Device).where(Device.user_id == current_user.id).order_by(Device.last_seen.desc())
    )
    devices = result.scalars().all()
    max_devices = await get_max_devices(db)
    return {
        "devices": [
            {
                "id": str(d.id),
                "hardware_id": d.hardware_id,
                "hardware_id_short": f"{d.hardware_id[:8]}...{d.hardware_id[-6:]}",
                "device_name": d.device_name or "Unknown device",
                "cpu_model": d.cpu_model or "",
                "registered_at": d.registered_at.isoformat() if d.registered_at else None,
                "last_seen": d.last_seen.isoformat() if d.last_seen else None,
                "last_ip": d.last_ip or "",
                "is_blocked": d.is_blocked,
            }
            for d in devices
        ],
        "total": len(devices),
        "limit": max_devices,
    }


@router.delete("/devices/{device_id}")
async def remove_device(
    device_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Admin-only: Remove a registered device and revoke its license.
    Sets a removal cooldown on the user based on their active plan duration:
      - Monthly plan (<=31 days): locked for 1 month
      - Yearly / longer: locked for 3 months
    Users cannot call this themselves — only via admin panel after ticket review.
    """
    # This endpoint is admin-only — regular users should not be able to call it
    # Admin panel uses admin session token, not user Bearer token
    # For now, block self-removal: user cannot remove their own devices
    raise HTTPException(403, "Device removal must be done by support. Please raise a support ticket from your profile.")


# ── Device removal requests ───────────────────────────────────────────────────

class DeviceRemovalRequestBody(BaseModel):
    device_id: str
    reason: str = Field(..., min_length=10, max_length=1000)


@router.post("/device-removal-request", status_code=201)
async def request_device_removal(
    body: DeviceRemovalRequestBody,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Submit a device removal request. Admin reviews and approves/rejects."""
    import uuid as _uuid

    # Verify device belongs to this user
    try:
        device_uuid = _uuid.UUID(body.device_id)
    except ValueError:
        raise HTTPException(400, "Invalid device ID")

    result = await db.execute(
        select(Device).where(Device.id == device_uuid, Device.user_id == current_user.id)
    )
    device = result.scalar_one_or_none()
    if not device:
        raise HTTPException(404, "Device not found")

    # Check for existing pending request for this device
    existing = await db.execute(
        select(DeviceRemovalRequest).where(
            DeviceRemovalRequest.device_id == device_uuid,
            DeviceRemovalRequest.status == "pending",
        )
    )
    if existing.scalar_one_or_none():
        raise HTTPException(409, "A pending removal request already exists for this device")

    req = DeviceRemovalRequest(
        user_id=current_user.id,
        device_id=device_uuid,
        device_name=device.device_name or "Unknown device",
        hardware_id=device.hardware_id,
        reason=body.reason,
        status="pending",
    )
    db.add(req)
    await db.commit()
    await db.refresh(req)

    from ..discord import alert_device_removal_request
    alert_device_removal_request(
        request_id=str(req.id),
        user_email=current_user.email,
        user_name=current_user.name,
        device_name=device.device_name or "Unknown device",
        hardware_id=device.hardware_id,
        reason=body.reason,
    )

    return {"id": str(req.id), "status": "pending"}


@router.get("/device-removal-requests")
async def list_device_removal_requests(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List all device removal requests for the current user."""
    result = await db.execute(
        select(DeviceRemovalRequest)
        .where(DeviceRemovalRequest.user_id == current_user.id)
        .order_by(DeviceRemovalRequest.created_at.desc())
    )
    requests = result.scalars().all()
    return {
        "requests": [
            {
                "id": str(r.id),
                "device_id": str(r.device_id),
                "device_name": r.device_name,
                "reason": r.reason,
                "status": r.status,
                "admin_note": r.admin_note or "",
                "created_at": r.created_at.isoformat() if r.created_at else None,
                "resolved_at": r.resolved_at.isoformat() if r.resolved_at else None,
            }
            for r in requests
        ]
    }
