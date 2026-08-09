"""Paddle (international) checkout creation, transaction verification/polling, webhook."""

import hashlib
import hmac
import json
import logging
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...config import settings
from ...database import get_db, async_session
from ...db_concurrency import db_write_slot
from ...deps import get_current_user
from ...geo import get_client_ip
from ...models import ActivationCode, CheckoutToken, Device, License, Payment, User
from .activation import _activate_license, _guard_no_active_premium, complete_payment_activation
from .checkout import CHECKOUT_TOKEN_TTL
from .plans import _resolve_geo, get_paddle_plan, get_plan, paddle_request

logger = logging.getLogger("orieon.payment")
router = APIRouter()


def _parse_paddle_transaction_fields(data: dict) -> tuple[str, str, str, str, int]:
    """Extract (customer_id, price_id, currency, invoice_number, amount_cents)
    from a Paddle transaction payload. Shared by paddle_verify_transaction
    (polling) and paddle_webhook (transaction.completed) — same payload shape."""
    customer_id = data.get("customer_id", "")
    items = data.get("items", [])
    price_id = items[0].get("price", {}).get("id", "") if items else ""
    currency = data.get("currency_code", "USD")
    invoice_number = data.get("invoice_number", "")
    total = data.get("details", {}).get("totals", {}).get("total", "0")
    try:
        amount_cents = int(float(total) * 100) if "." in str(total) else int(total)
    except Exception:
        amount_cents = 0
    return customer_id, price_id, currency, invoice_number, amount_cents


def verify_paddle_webhook(body: bytes, sig_header: str) -> dict:
    """Verify Paddle webhook signature (HMAC-SHA256 with timestamp)."""
    secret = settings.PADDLE_WEBHOOK_SECRET
    if not secret:
        raise HTTPException(400, "Paddle webhook secret not configured")
    # Paddle sig format: ts=...;h1=...
    parts = {}
    for part in sig_header.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            parts[k] = v
    ts = parts.get("ts", "")
    h1 = parts.get("h1", "")
    if not ts or not h1:
        raise HTTPException(400, "Invalid Paddle signature format")
    signed_payload = f"{ts}:{body.decode()}"
    expected = hmac.new(secret.encode(), signed_payload.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, h1):
        raise HTTPException(400, "Invalid Paddle signature")
    return json.loads(body)


# ── Paddle: create checkout ───────────────────────────────────────────────────

@router.post("/paddle/create-checkout")
async def paddle_create_checkout(request: Request):
    """Create a Paddle checkout URL for non-India users."""
    if settings.MAINTENANCE_MODE:
        raise HTTPException(status_code=503, detail="Payments are temporarily unavailable. Please try again shortly.")
    if not settings.ENABLE_PADDLE:
        raise HTTPException(status_code=503, detail="International payments are temporarily unavailable.")
    body = await request.json()
    user_id = body.get("user_id", "")
    plan_key = body.get("plan", "")

    if not user_id or not plan_key:
        raise HTTPException(400, "Missing user_id or plan")
    # plan_key IS the Paddle price ID for this path (international plans
    # live in Paddle's own catalog, not the India-only `plans` DB table).
    paddle_plan = await get_paddle_plan(plan_key)
    if paddle_plan is None:
        raise HTTPException(400, f"Invalid plan: {plan_key!r}")

    import uuid as _uuid
    try:
        _uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(400, "Invalid user_id format")

    async with db_write_slot():
        return await _paddle_create_checkout_impl(request, user_id, plan_key, paddle_plan)


async def _paddle_create_checkout_impl(request: Request, user_id: str, plan_key: str, paddle_plan: dict):
    ip = get_client_ip(request)
    # Geo resolution is an external HTTP call — resolve before opening any DB
    # session (see the paddle_request note below for why this matters).
    geo = await _resolve_geo(request)
    if geo.get("country_code", "").upper() == "IN" and not geo.get("is_vpn", False):
        raise HTTPException(400, "Paddle is not the payment provider for your region")

    async with async_session() as db:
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

        # Prevent double-paying: block if the user already holds an active premium
        # license (same guard as the Razorpay path).
        await _guard_no_active_premium(db, user)

        # plan_key is the Paddle price ID itself — no separate mapping needed,
        # Paddle's catalog is the single source of truth for international plans.
        price_id = plan_key
        amount = paddle_plan["amount"]

        hw_id = checkout_token.device_id
        if not hw_id:
            dev_result = await db.execute(
                select(Device).where(Device.user_id == user.id).order_by(Device.last_seen.desc())
            )
            device = dev_result.scalar_one_or_none()
            hw_id = device.hardware_id if device else ""

        user_email = user.email
        user_name = user.name or ""

    # paddle_request is an external HTTP call to Paddle's API — done here,
    # with no DB session open. Previously this ran with `db` (opened via
    # Depends(get_db) for the whole request) held open for the entire round
    # trip, exhausting the QueuePool under concurrent checkouts (same root
    # cause fixed in razorpay.py's create_checkout_order).
    checkout_data = await paddle_request("POST", "/transactions", {
        "items": [{"price_id": price_id, "quantity": 1}],
        "customer": {"email": user_email},
        "custom_data": {"user_id": user_id, "plan": plan_key},
        "checkout": {"url": "https://orieon.in/payment-success"},
    })

    logger.info(f"Paddle transaction response: {checkout_data}")
    checkout_url = checkout_data["data"]["checkout"]["url"]
    txn_id = checkout_data["data"]["id"]

    async with async_session() as db:
        payment = Payment(
            user_id=user_id, user_email=user_email, hardware_id=hw_id,
            paddle_transaction_id=txn_id,
            paddle_price_id=price_id,
            plan=plan_key, amount=amount, currency=paddle_plan["currency"],
            status="created", ip_address=ip,
            payment_provider="paddle",
            buyer_name=user_name,
            buyer_country=geo.get("country_code", ""),
            buyer_city=geo.get("city", ""),
        )
        db.add(payment)
        await db.commit()

    return {"url": checkout_url, "transaction_id": txn_id}


@router.get("/paddle/latest-pending")
async def paddle_latest_pending(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return the transaction_id of the user's most recent pending Paddle payment (created in last 30min)."""
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=30)
    result = await db.execute(
        select(Payment).where(
            Payment.user_id == current_user.id,
            Payment.payment_provider == "paddle",
            Payment.status == "created",
            Payment.created_at >= cutoff,
        ).order_by(Payment.created_at.desc())
    )
    pay = result.scalars().first()
    if not pay or not pay.paddle_transaction_id:
        return {"transaction_id": None}
    return {"transaction_id": pay.paddle_transaction_id}


@router.post("/paddle/verify-transaction")
async def paddle_verify_transaction(
    request: Request,
    current_user: User = Depends(get_current_user),
):
    """Poll Paddle directly to check if a transaction completed — fallback if webhook fails."""
    body = await request.json()
    txn_id = body.get("transaction_id", "").strip()
    if not txn_id:
        raise HTTPException(400, "Missing transaction_id")

    async with db_write_slot():
        return await _paddle_verify_transaction_impl(txn_id, current_user)


async def _paddle_verify_transaction_impl(txn_id: str, current_user: User):
    # Already processed via webhook? Use row lock to prevent race condition.
    # This check + the Paddle API call below used to run inside the SAME
    # open session — meaning the row-level lock on ActivationCode stayed
    # held for the entire external HTTP round trip to Paddle, serializing
    # any other verify attempt for the same payment AND tying up a pooled
    # connection the whole time. Now the lock is only held for the quick
    # existence check; it's released before the external call happens.
    async with async_session() as db:
        existing = await db.execute(
            select(ActivationCode).where(ActivationCode.payment_id == txn_id).with_for_update()
        )
        already_processed = existing.scalar_one_or_none() is not None

        if already_processed:
            lic_result = await db.execute(
                select(License)
                .where(License.user_id == current_user.id, License.is_revoked == False)
                .order_by(License.issued_at.desc())
            )
            lic = lic_result.scalars().first()
            if lic:
                return {
                    "status": "already_activated",
                    "has_license": True,
                    "tier": lic.tier,
                    "license_key": lic.license_key,
                    "expires_at": lic.expires_at.isoformat(),
                }

    # Fetch from Paddle API — no DB session open during this external call.
    try:
        paddle_resp = await paddle_request("GET", f"/transactions/{txn_id}")
    except HTTPException:
        raise HTTPException(502, "Could not reach payment gateway")

    data = paddle_resp.get("data", {})
    status = data.get("status", "")

    if status != "completed":
        return {"status": status, "has_license": False}

    # Verify this transaction belongs to this user
    custom_data = data.get("custom_data") or {}
    txn_user_id = custom_data.get("user_id", "")
    if txn_user_id != str(current_user.id):
        raise HTTPException(403, "Transaction does not belong to this user")

    plan_key = custom_data.get("plan", "premium_yearly")
    paddle_customer_id, price_id, currency, paddle_invoice_number, amount_cents = _parse_paddle_transaction_fields(data)

    async with async_session() as db:
        plan = await get_plan(db, plan_key)
        if not plan or plan["tier"] not in ("free_trial", "premium"):
            raise HTTPException(400, f"Unknown plan: {plan_key}")

        code_str, lic, inv_no, expires_at = await _activate_license(
            db, current_user, plan, plan_key, txn_id, "paddle"
        )
        if paddle_invoice_number:
            inv_no = paddle_invoice_number

        pay_result = await db.execute(
            select(Payment).where(Payment.user_id == current_user.id, Payment.status == "created")
            .order_by(Payment.created_at.desc())
        )
        pay_record = pay_result.scalars().first()

        if pay_record:
            pay_record.paddle_transaction_id = txn_id
            pay_record.paddle_customer_id = paddle_customer_id
            pay_record.paddle_price_id = price_id
            pay_record.status = "captured"
            pay_record.activation_code = code_str
            pay_record.license_id = lic.id
            pay_record.captured_at = datetime.now(timezone.utc)
            pay_record.invoice_number = inv_no
            pay_record.payment_method = "card"
        else:
            pay_record = Payment(
                user_id=current_user.id, user_email=current_user.email, hardware_id="",
                paddle_transaction_id=txn_id,
                paddle_customer_id=paddle_customer_id,
                paddle_price_id=price_id,
                plan=plan_key, amount=amount_cents, currency=currency,
                status="captured", activation_code=code_str, license_id=lic.id,
                captured_at=datetime.now(timezone.utc), invoice_number=inv_no,
                payment_provider="paddle", payment_method="card",
                buyer_name=current_user.name or "",
            )
            db.add(pay_record)

        try:
            amount_display = await complete_payment_activation(
                db, current_user, plan, lic, expires_at,
                payment_id=txn_id, inv_no=inv_no,
                amount_for_display=amount_cents, currency=currency,
                payment_method_display="Card", payment_provider="paddle",
                buyer_country=pay_record.buyer_country if pay_record else "",
                commit_error_context="paddle verify-transaction",
            )
        except Exception:
            raise HTTPException(500, "Failed to activate license")

        return {
            "status": "activated",
            "has_license": True,
            "tier": plan["tier"],
            "license_key": lic.license_key,
            "expires_at": expires_at.isoformat(),
        }


@router.post("/paddle/webhook")
async def paddle_webhook(request: Request, db: AsyncSession = Depends(get_db)):
    """Handle Paddle webhook — transaction.completed event."""
    body = await request.body()
    sig = request.headers.get("paddle-signature", "")
    event = verify_paddle_webhook(body, sig)

    event_type = event.get("event_type", "")

    if event_type == "transaction.completed":
        data = event.get("data", {})
        paddle_txn_id = data.get("id", "")
        custom_data = data.get("custom_data") or {}
        user_id = custom_data.get("user_id", "")
        plan_key = custom_data.get("plan", "premium_yearly")

        if not user_id:
            return {"ok": True, "skipped": "no user_id in custom_data"}

        # idempotency
        existing = await db.execute(
            select(ActivationCode).where(ActivationCode.payment_id == paddle_txn_id)
        )
        if existing.scalar_one_or_none():
            return {"ok": True, "skipped": "already processed"}

        plan = await get_plan(db, plan_key)
        if not plan or plan["tier"] not in ("free_trial", "premium"):
            return {"ok": True, "skipped": f"unknown plan: {plan_key}"}

        user = await db.get(User, user_id)
        if not user:
            return {"ok": True, "skipped": "user not found"}

        paddle_customer_id, price_id, currency, paddle_invoice_number, amount_cents = _parse_paddle_transaction_fields(data)

        code_str, lic, inv_no, expires_at = await _activate_license(
            db, user, plan, plan_key, paddle_txn_id, "paddle"
        )
        # Use Paddle's real invoice number if available
        if paddle_invoice_number:
            inv_no = paddle_invoice_number

        pay_result = await db.execute(
            select(Payment).where(Payment.paddle_transaction_id == paddle_txn_id)
        )
        pay_record = pay_result.scalars().first()

        if pay_record:
            pay_record.paddle_transaction_id = paddle_txn_id
            pay_record.paddle_customer_id = paddle_customer_id
            pay_record.paddle_price_id = price_id
            pay_record.status = "captured"
            pay_record.activation_code = code_str
            pay_record.license_id = lic.id
            pay_record.captured_at = datetime.now(timezone.utc)
            pay_record.invoice_number = inv_no
            pay_record.payment_method = "card"
        else:
            pay_record = Payment(
                user_id=user.id, user_email=user.email, hardware_id="",
                paddle_transaction_id=paddle_txn_id,
                paddle_customer_id=paddle_customer_id,
                paddle_price_id=price_id,
                plan=plan_key, amount=amount_cents, currency=currency,
                status="captured", activation_code=code_str, license_id=lic.id,
                captured_at=datetime.now(timezone.utc), invoice_number=inv_no,
                payment_provider="paddle", payment_method="card",
                buyer_name=user.name or "",
            )
            db.add(pay_record)

        try:
            await complete_payment_activation(
                db, user, plan, lic, expires_at,
                payment_id=paddle_txn_id, inv_no=inv_no,
                amount_for_display=amount_cents, currency=currency,
                payment_method_display="Card", payment_provider="paddle",
                buyer_country=pay_record.buyer_country if pay_record else "",
                commit_error_context="paddle webhook",
            )
        except Exception:
            return {"ok": False, "error": "db_commit_failed"}

    elif event_type == "transaction.payment_failed":
        data = event.get("data", {})
        paddle_txn_id = data.get("id", "")
        if paddle_txn_id:
            pay_result = await db.execute(
                select(Payment).where(Payment.paddle_transaction_id == paddle_txn_id)
            )
            pay_record = pay_result.scalar_one_or_none()
            if pay_record:
                pay_record.status = "failed"
                await db.commit()

    return {"ok": True}


@router.get("/paddle/success", response_class=HTMLResponse)
async def paddle_success():
    return HTMLResponse("""<!DOCTYPE html><html><head><meta charset="UTF-8">
<title>Payment successful — Orieon</title>
<style>body{margin:0;background:#0b0b0d;color:#e8e8e8;font-family:-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;}</style>
</head><body>
<div style="text-align:center;max-width:360px;padding:24px;">
  <div style="width:64px;height:64px;background:rgba(74,222,128,.12);border-radius:50%;display:flex;align-items:center;justify-content:center;margin:0 auto 16px;">
    <svg width="32" height="32" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="11" stroke="#4ade80" stroke-width="1.5"/><path d="M7 12.5l3.5 3.5 6.5-7" stroke="#4ade80" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
  </div>
  <h1 style="margin:0 0 8px;font-size:20px;font-weight:700;">Payment successful!</h1>
  <p style="color:#666;font-size:13px;line-height:1.7;">Your Orieon Premium subscription is now active.<br>Return to the app — your license will load automatically.</p>
  <p style="color:#444;font-size:11px;margin-top:20px;">You can close this tab.</p>
</div>
</body></html>""")
