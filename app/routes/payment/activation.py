"""License activation: ActivationCode + License creation, and the shared
post-payment-success tail (commit, SSE notify, email, Discord alerts) used by
all four payment-confirmation call sites (Razorpay verify/webhook, Paddle
verify/webhook)."""

import asyncio
import hashlib
import logging
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...email_service import send_license_key_email
from ...license_utils import sign_license
from ...models import ActivationCode, Device, License, User
# checkout.py holds the SSE queue module state; no cycle since checkout.py
# only imports from plans.py, never from this module.
from .checkout import _notify_payment

# Thin re-export: the actual implementation lives in admin/_shared.py (used
# internally by admin's licensing.py) to avoid keeping two byte-identical
# copies of the same code generator. Function NAME kept unchanged since
# auth/signup_login.py imports it as `generate_activation_code` from this
# package. No circular import: admin/_shared.py has no payment dependency.
from ..admin._shared import generate_code as generate_activation_code

logger = logging.getLogger("orieon.payment")


def _make_invoice_number(payment_id: str) -> str:
    suffix = hashlib.sha256(payment_id.encode()).hexdigest()[:5].upper()
    return f"INV-{datetime.now(timezone.utc).strftime('%Y%m')}-{suffix}"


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


async def _guard_no_active_premium(db: AsyncSession, user: User) -> None:
    """Block checkout if the user already holds an active (non-revoked,
    unexpired) premium license — raises 409. Shared by create_checkout_order
    (Razorpay) and paddle_create_checkout (Paddle); the frontend already
    surfaces "already_subscribed", but this enforces it server-side so a
    direct API call or a UI race can't create a second overlapping order."""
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


async def complete_payment_activation(
    db: AsyncSession,
    user: User,
    plan: dict,
    lic: License,
    expires_at,
    *,
    payment_id: str,
    inv_no: str,
    amount_for_display: int,
    currency: str,
    payment_method_display: str,
    payment_provider: str,
    buyer_country: str = "",
    notify_payload_extra: dict | None = None,
    commit_error_context: str = "",
) -> str:
    """Common tail shared by verify_payment, razorpay_webhook,
    paddle_verify_transaction and paddle_webhook: commit the DB changes made
    by the caller (Payment record fields must already be set on the session),
    notify the SSE payment stream, send the license-key email, and fire
    Discord alerts. Returns the formatted amount_display string (some callers
    reuse it in their JSON response).

    NOTE: this does NOT call _activate_license — callers do that first (and
    build/attach their own Payment record, since that shape differs per
    provider/webhook vs API-verify path), then pass the results in here.
    """
    from ...geo import _format_amount
    amount_display = _format_amount(amount_for_display, currency)

    try:
        await db.commit()
    except Exception as e:
        await db.rollback()
        logger.error(f"{commit_error_context} commit failed | user={user.email} | payment={payment_id} | {e}")
        raise

    # The DB commit above is the source of truth — the license/payment are
    # already saved at this point. The SSE notification below is a best-effort
    # nicety (lets the browser update instantly instead of polling); a Redis
    # outage here must NEVER be allowed to make an already-successful payment
    # look like a failure to the caller (which could trigger a Razorpay/Paddle
    # webhook retry of a payment that's already fully processed).
    try:
        payload = {
            "has_license": True, "tier": plan["tier"],
            "license_key": lic.license_key,
            "issued_at": lic.issued_at.isoformat() if lic.issued_at else None,
            "expires_at": expires_at.isoformat(),
        }
        if notify_payload_extra:
            payload.update(notify_payload_extra)
        await _notify_payment(str(user.id), payload)
    except Exception as e:
        logger.warning(f"{commit_error_context} payment succeeded but SSE notify failed (client will fall back to polling) | user={user.email} | payment={payment_id} | {e}")

    asyncio.create_task(send_license_key_email(
        user.email, plan["tier"], expires_at.isoformat(),
        payment_id=payment_id, plan_name=plan.get("description", ""),
        amount=amount_display, name=user.name or "", invoice_number=inv_no,
        payment_method=payment_method_display, payment_provider=payment_provider,
        buyer_country=buyer_country,
    ))

    from ...discord import alert_new_payment, alert_license_activated
    alert_new_payment(str(user.id), plan["tier"], amount_display)
    alert_license_activated(str(user.id), plan["tier"])

    return amount_display
