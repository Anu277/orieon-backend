"""Auth routes: signup, login, web-login, start-trial, generate-device-signature."""

import logging
import re
import secrets
import string
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ...auth_utils import hash_password, verify_password
from ...config import settings as app_settings
from ...database import get_db
from ...geo import geolocate_ip, get_client_ip
from ...security import log_security_alert
from ...deps import get_current_user, get_free_trial_months, get_max_devices, get_max_trial_devices, require_app_client
from ...email_service import send_verification_email, send_password_reset_email, send_new_device_email
from ...license_utils import create_session_token, sign_license
from ...models import Device, License, Notification, User
from ...device_fingerprint import (
    verify_device_fingerprint_or_raise,
    compute_device_fingerprint,
    build_fingerprint_components,
)
from ...rate_limit_helper import require_rate_limit
from .schemas import (
    CURRENT_TERMS_VERSION,
    GenerateDeviceSignatureRequest,
    GenerateDeviceSignatureResponse,
    LoginRequest,
    SignupRequest,
    WebLoginRequest,
)

logger = logging.getLogger("orieon.auth")

router = APIRouter()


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
    # Verify HMAC signature (proves device ownership) — REQUIRED, not optional.
    # A missing/invalid signature means the request didn't come from a genuine
    # signed client (e.g. a hand-crafted API call).
    async def _signup_on_fail(stage: str, reason: str = "") -> str:
        await db.rollback()
        if stage == "missing_hw_sig":
            logger.warning("Device verification failed for signup: missing signature")
            return "Device verification failed: missing signature"
        if stage == "invalid_hw_sig":
            logger.warning(f"Device verification failed for signup: {reason}")
            return f"Device verification failed: {reason}"
        if stage == "missing_client_sig":
            logger.warning("Client fingerprint verification failed for signup: missing signature")
            return "Device verification failed"
        logger.warning(f"Client fingerprint verification failed for signup: {reason}")
        return "Device verification failed"

    await verify_device_fingerprint_or_raise(
        body.device_fingerprint,
        hmac_key=app_settings.HMAC_DEVICE_KEY,
        client_key=app_settings.CLIENT_FINGERPRINT_KEY,
        on_fail=_signup_on_fail,
    )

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
    from ...personality import get_msg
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
    from ...discord import alert_new_signup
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
    from ...models import ActivationCode
    from ..payment import generate_activation_code
    from ...email_service import send_free_trial_code_email, send_welcome_trial_email

    user = current_user

    # Rate limit: 5 sends per day per user
    rl_key = f"start-trial:{user.id}"
    require_rate_limit(rl_key, 5, 86400, "Too many code requests. Please wait {retry_after} seconds before trying again.")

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
    email_key = f"login-email:{body.email.lower()}"
    require_rate_limit(email_key, 5, 300, "Too many login attempts for this email. Please wait {retry_after} seconds.")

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
    # A missing/invalid signature means the request didn't come from a genuine
    # signed client (e.g. a hand-crafted API call bypassing the app entirely).
    async def _login_on_fail(stage: str, reason: str = "") -> str:
        import asyncio as _asyncio
        ip = get_client_ip(request)
        if stage == "missing_hw_sig":
            _asyncio.create_task(log_security_alert(
                alert_type="tampered_signature",
                severity="high",
                source_ip=ip,
                endpoint="/api/auth/login",
                details="Device fingerprint verification failed: missing signature",
                device_id=body.device_fingerprint.hardware_id,
            ))
        elif stage == "invalid_hw_sig":
            _asyncio.create_task(log_security_alert(
                alert_type="tampered_signature",
                severity="high",
                source_ip=ip,
                endpoint="/api/auth/login",
                details=f"Device fingerprint verification failed: {reason}",
                device_id=body.device_fingerprint.hardware_id,
            ))
        elif stage == "missing_client_sig":
            _asyncio.create_task(log_security_alert(
                alert_type="tampered_components",
                severity="high",
                source_ip=ip,
                endpoint="/api/auth/login",
                details="Client fingerprint component verification failed: missing signature",
                device_id=body.device_fingerprint.hardware_id,
            ))
        else:  # invalid_client_sig
            _asyncio.create_task(log_security_alert(
                alert_type="tampered_components",
                severity="high",
                source_ip=ip,
                endpoint="/api/auth/login",
                details=f"Client fingerprint component verification failed: {reason}",
                device_id=body.device_fingerprint.hardware_id,
            ))
        return "Device verification failed"

    await verify_device_fingerprint_or_raise(
        body.device_fingerprint,
        hmac_key=app_settings.HMAC_DEVICE_KEY,
        client_key=app_settings.CLIENT_FINGERPRINT_KEY,
        on_fail=_login_on_fail,
    )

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
        from ...discord import alert_new_device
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


@router.post("/web-login")
async def web_login(body: WebLoginRequest, request: Request, db: AsyncSession = Depends(get_db)):
    """Web dashboard login — validates credentials only, no device registration."""
    ip = get_client_ip(request)
    email_key = f"login-email:{body.email.lower()}"
    require_rate_limit(email_key, 5, 300, "Too many login attempts. Please wait {retry_after} seconds.")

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
