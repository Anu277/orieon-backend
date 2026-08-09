"""Razorpay (India) checkout order creation, payment verification, and webhook."""

import asyncio
import hashlib
import hmac
import json
import logging
from datetime import datetime, timezone

import httpx
from fastapi import APIRouter, HTTPException, Request, Depends
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...config import settings
from ...database import get_db, async_session
from ...db_concurrency import db_write_slot
from ...geo import get_client_ip
from ...models import ActivationCode, CheckoutToken, Device, License, Payment, User
from .activation import _activate_license, _guard_no_active_premium, complete_payment_activation
from .checkout import CHECKOUT_TOKEN_TTL
from .plans import _resolve_geo, get_plan

logger = logging.getLogger("orieon.payment")
router = APIRouter()


class VerifyPaymentRequest(BaseModel):
    razorpay_order_id: str
    razorpay_payment_id: str
    razorpay_signature: str
    user_id: str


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


def _extract_payment_method_detail(payment_entity: dict) -> str:
    """The non-card method-specific detail (UPI VPA / bank name / wallet name)
    Razorpay returns on the payment entity — persisted to Payment.payment_method_detail
    so it survives past the one-time invoice email (previously only computed
    transiently for the email and never stored, meaning a re-requested invoice
    or an admin lookup later had no way to recover it)."""
    method = (payment_entity.get("method") or "").lower()
    if method == "upi":
        return payment_entity.get("vpa", "") or ""
    if method == "netbanking":
        return payment_entity.get("bank", "") or ""
    if method == "wallet":
        return payment_entity.get("wallet", "") or ""
    return ""


def _format_payment_method_display(payment_entity: dict) -> str:
    """Human-readable payment method for the invoice/receipt email, covering
    every method Razorpay actually returns sub-details for (card/upi/
    netbanking/wallet/emi) instead of only card and a raw fallback for
    everything else."""
    method = (payment_entity.get("method") or "").lower()
    detail = _extract_payment_method_detail(payment_entity)

    if method == "card":
        card_info = payment_entity.get("card", {}) or {}
        brand = card_info.get("network", "")
        last4 = card_info.get("last4", "")
        if brand and last4:
            return f"{brand.title()} •••• {last4}"
        return "Card"

    if method == "upi":
        return f"UPI ({detail})" if detail else "UPI"

    if method == "netbanking":
        return f"Netbanking ({detail})" if detail else "Netbanking"

    if method == "wallet":
        return f"{detail.title()} Wallet" if detail else "Wallet"

    if method == "emi":
        card_info = payment_entity.get("card", {}) or {}
        brand = card_info.get("network", "")
        last4 = card_info.get("last4", "")
        base = f"{brand.title()} •••• {last4}" if (brand and last4) else "Card"
        return f"{base} (EMI)"

    return method.upper() if method else "—"


def verify_razorpay_webhook(body: bytes, signature: str) -> bool:
    if not settings.RAZORPAY_WEBHOOK_SECRET:
        return False
    expected = hmac.new(
        settings.RAZORPAY_WEBHOOK_SECRET.encode(), body, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, signature)


# ── Razorpay: create order ─────────────────────────────────────────────────────

@router.post("/checkout-order")
async def create_checkout_order(request: Request):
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

    import uuid as _uuid
    try:
        _uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(400, "Invalid user_id format")

    async with db_write_slot():
        return await _create_checkout_order_impl(request, user_id, plan_key)


async def _create_checkout_order_impl(request: Request, user_id: str, plan_key: str):
    ip = get_client_ip(request)
    # Geo resolution is an external HTTP call — do it before opening any DB
    # session (see razorpay_request note below for why this matters).
    geo = await _resolve_geo(request)

    async with async_session() as db:
        plan_row = await get_plan(db, plan_key)
        if plan_row is None:
            raise HTTPException(400, f"Invalid plan: {plan_key!r}")

        recent_token = await db.execute(
            select(CheckoutToken).where(
                CheckoutToken.user_id == user_id,
                CheckoutToken.used == True,
                CheckoutToken.created_at > datetime.now(timezone.utc) - CHECKOUT_TOKEN_TTL,
            ).order_by(CheckoutToken.created_at.desc())
        )
        checkout_token = recent_token.scalars().first()
        if not checkout_token:
            raise HTTPException(403, "No valid checkout session")

        user = await db.get(User, user_id)
        if not user:
            raise HTTPException(404, "User not found")

        # Prevent double-paying: block a new order if the user already holds an
        # active (non-revoked, unexpired) premium license. The frontend already
        # surfaces "already_subscribed", but this enforces it server-side so a
        # direct API call or a UI race can't create a second overlapping order.
        await _guard_no_active_premium(db, user)

        # Amount comes straight from the plan's own DB row (India/Razorpay only —
        # this route requires provider == razorpay implicitly via the checkout
        # page, so the plan's stored amount/currency is authoritative).
        amount = plan_row["amount"]
        currency = plan_row["currency"]

        hw_id = checkout_token.device_id
        if not hw_id:
            # Fallback for checkouts with no device_id on the token (e.g. web-initiated) —
            # best-effort guess at which device this user most recently used.
            dev_result = await db.execute(
                select(Device).where(Device.user_id == user.id).order_by(Device.last_seen.desc())
            )
            device = dev_result.scalar_one_or_none()
            hw_id = device.hardware_id if device else ""

        user_email = user.email
        user_name = user.name or ""

    # razorpay_request is an external HTTP call to Razorpay's API — done here,
    # with no DB session open, instead of the previous shape where `db`
    # (opened via Depends(get_db) for the whole request) stayed open for the
    # entire round trip. Under concurrent checkouts this held pooled
    # connections idle waiting on Razorpay, exhausting the QueuePool and
    # timing out unrelated requests.
    order_data = await razorpay_request("POST", "/orders", {
        "amount": amount,
        "currency": currency,
        "receipt": f"orieon_{user_id[:8]}_{plan_key}",
        "notes": {"user_id": user_id, "plan": plan_key, "user_email": user_email},
    })

    async with async_session() as db:
        payment = Payment(
            user_id=user_id, user_email=user_email, hardware_id=hw_id,
            razorpay_order_id=order_data["id"],
            plan=plan_key, amount=amount, currency=currency,
            status="created", ip_address=ip,
            payment_provider="razorpay",
            buyer_name=user_name,
            buyer_country=geo.get("country_code", ""),
            buyer_city=geo.get("city", ""),
        )
        db.add(payment)
        await db.commit()

    return {"order_id": order_data["id"], "amount": amount, "currency": currency}


@router.post("/verify")
async def verify_payment(body: VerifyPaymentRequest):
    """Verify Razorpay payment signature and activate license."""
    if not verify_razorpay_signature(body.razorpay_order_id, body.razorpay_payment_id, body.razorpay_signature):
        raise HTTPException(400, "Invalid payment signature")

    async with db_write_slot():
        return await _verify_payment_impl(body)


async def _verify_payment_impl(body: VerifyPaymentRequest):
    # Fetch order + payment details from Razorpay's API BEFORE opening any DB
    # session. Neither call depends on DB state — both only need IDs already
    # present on `body`. Previously these two external HTTP calls (plus the
    # with_for_update() duplicate-check lock) ran with `db` open for the
    # whole function, holding a pooled connection for the full round trip to
    # Razorpay — under concurrent verifies this exhausted the QueuePool and
    # caused unrelated endpoints (e.g. /api/payment/my-subscription) to time
    # out waiting for a connection that verify_payment wasn't even using yet.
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

    async with async_session() as db:
        existing = await db.execute(
            select(Payment)
            .where(Payment.razorpay_payment_id == body.razorpay_payment_id)
            .with_for_update()  # Row-level lock — blocks concurrent verify for same payment_id
        )
        if existing.scalars().first():
            raise HTTPException(409, "This payment has already been processed")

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
            pay_record.payment_method_detail = _extract_payment_method_detail(rp_payment)

        method_display = _format_payment_method_display(rp_payment)

        try:
            amount_display = await complete_payment_activation(
                db, user, plan, lic, expires_at,
                payment_id=body.razorpay_payment_id, inv_no=inv_no,
                amount_for_display=plan["amount"], currency=plan["currency"],
                payment_method_display=method_display, payment_provider="razorpay",
                buyer_country=card_country or (pay_record.buyer_country if pay_record else ""),
                commit_error_context="verify_payment",
            )
        except Exception:
            raise HTTPException(500, f"Activation failed. Contact support with payment ID: {body.razorpay_payment_id}")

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
            pay_record.payment_method_detail = _extract_payment_method_detail(payment_entity)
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
                payment_method_detail=_extract_payment_method_detail(payment_entity),
                buyer_name=user.name or "",
            )
            db.add(pay_record)

        method_display = _format_payment_method_display(payment_entity)

        try:
            await complete_payment_activation(
                db, user, plan, lic, expires_at,
                payment_id=payment_id, inv_no=inv_no,
                amount_for_display=plan["amount"], currency=plan["currency"],
                payment_method_display=method_display, payment_provider="razorpay",
                commit_error_context="webhook",
            )
        except Exception:
            return {"ok": False, "error": "db_commit_failed"}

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
