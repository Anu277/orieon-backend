"""User-facing subscription status + payment history, and license-status check."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...database import get_db
from ...deps import get_current_user
from ...models import License, Payment, Plan, User
from ...rate_limit_helper import require_rate_limit

router = APIRouter()

_PROVIDER_DISPLAY = {"razorpay": "Razorpay", "paddle": "Paddle"}


def _payment_method_display(p: Payment) -> str:
    """Mirrors razorpay.py's _format_payment_method_display, reconstructed
    from the persisted Payment row instead of a live API response — this is
    exactly why payment_method_detail (UPI VPA / bank / wallet name) is
    stored rather than only computed transiently at original-send time."""
    method = (p.payment_method or "").lower()
    if method == "card":
        if p.card_brand and p.card_last4:
            return f"{p.card_brand.title()} •••• {p.card_last4}"
        return "Card"
    if method == "upi":
        return f"UPI ({p.payment_method_detail})" if p.payment_method_detail else "UPI"
    if method == "netbanking":
        return f"Netbanking ({p.payment_method_detail})" if p.payment_method_detail else "Netbanking"
    if method == "wallet":
        return f"{p.payment_method_detail.title()} Wallet" if p.payment_method_detail else "Wallet"
    if method == "emi":
        base = f"{p.card_brand.title()} •••• {p.card_last4}" if (p.card_brand and p.card_last4) else "Card"
        return f"{base} (EMI)"
    return method.upper() if method else ""


@router.get("/license-status")
async def check_license_status(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(
        select(License)
        .where(License.user_id == current_user.id, License.is_revoked == False)
        .order_by(License.issued_at.desc())
    )
    lic = result.scalars().first()
    if not lic or lic.expires_at < datetime.now(timezone.utc):
        return {"has_license": False, "tier": "free"}
    return {
        "has_license": True, "tier": lic.tier,
        "license_key": lic.license_key, "hardware_id": lic.hardware_id,
        "issued_at": lic.issued_at.isoformat() if lic.issued_at else None,
        "expires_at": lic.expires_at.isoformat(),
        "days_remaining": max(0, (lic.expires_at - datetime.now(timezone.utc)).days),
    }


@router.get("/my-subscription")
async def my_subscription(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return subscription status + payment history for the web dashboard."""
    now = datetime.now(timezone.utc)

    # Active license
    lic_result = await db.execute(
        select(License)
        .where(License.user_id == current_user.id, License.is_revoked == False)
        .order_by(License.expires_at.desc())
    )
    lic = lic_result.scalars().first()
    is_active = bool(lic and lic.expires_at > now)
    tier = lic.tier if lic else "free"
    expires_at = lic.expires_at.isoformat() if (lic and is_active) else None
    issued_at = lic.issued_at.isoformat() if (lic and lic.issued_at and is_active) else None

    tier_labels = {"premium": "Pro", "free_trial": "Free Trial", "free": "Free"}
    plan_label = tier_labels.get(tier, tier.title())

    # Payment history
    pay_result = await db.execute(
        select(Payment)
        .where(Payment.user_id == current_user.id, Payment.status == "captured")
        .order_by(Payment.created_at.desc())
        .limit(20)
    )
    payments = pay_result.scalars().all()

    return {
        "tier": tier,
        "is_active": is_active,
        "plan_label": plan_label,
        "expires_at": expires_at,
        "issued_at": issued_at,
        "payments": [
            {
                "id": str(p.id),
                "plan": p.plan,
                "amount": p.amount,
                "currency": p.currency,
                "status": p.status,
                "created_at": p.created_at.isoformat() if p.created_at else None,
                "invoice_number": p.invoice_number or "",
                "payment_provider": p.payment_provider or "",
                "payment_method": p.payment_method or "",
                "card_brand": p.card_brand or "",
                "card_last4": p.card_last4 or "",
            }
            for p in payments
        ],
    }


@router.post("/payments/{payment_id}/resend-invoice")
async def resend_invoice(
    payment_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Re-sends the invoice PDF for a past payment — e.g. the user needs a
    copy for expense reimbursement months after the original email. Rebuilds
    the invoice from the stored Payment/License/Plan rows rather than a live
    gateway API call, using the payment's own captured_at as the invoice
    date (not "now") so a resend doesn't misdate the receipt.

    Web dashboard only — the desktop app has no legitimate reason to trigger
    an email send, it should only ever do what a video player does. Every
    desktop-app request carries X-Orieon-App-Version (see require_app_client
    in deps.py); its presence here means this call didn't come from the
    dashboard and is rejected outright.
    """
    if request.headers.get("x-orieon-app-version"):
        raise HTTPException(403, "This action is only available from the web dashboard")

    await require_rate_limit(
        f"resend-invoice:{current_user.id}", 5, 3600,
        "Too many resend requests. Please wait {retry_after} seconds.",
    )

    payment = await db.get(Payment, payment_id)
    if not payment or payment.user_id != current_user.id:
        raise HTTPException(404, "Payment not found")
    if payment.status != "captured":
        raise HTTPException(400, "This payment was not completed — no invoice to resend")

    plan_row = await db.get(Plan, payment.plan)
    plan_name = plan_row.name if plan_row else payment.plan

    expires_at_iso = None
    if payment.license_id:
        lic = await db.get(License, payment.license_id)
        if lic:
            expires_at_iso = lic.expires_at.isoformat()
    if not expires_at_iso:
        raise HTTPException(409, "No license record found for this payment — contact support")

    from ...geo import _format_amount
    from ...email_service import send_license_key_email

    amount_display = _format_amount(payment.amount, payment.currency)
    transaction_id = payment.razorpay_payment_id or payment.paddle_transaction_id or ""

    ok = await send_license_key_email(
        current_user.email,
        plan_row.tier if plan_row else "premium",
        expires_at_iso,
        payment_id=transaction_id,
        plan_name=plan_name,
        amount=amount_display,
        name=current_user.name or "",
        invoice_number=payment.invoice_number or "",
        payment_method=_payment_method_display(payment),
        payment_provider=payment.payment_provider or "",
        buyer_country=payment.buyer_country or "",
        date_paid_override=payment.captured_at.isoformat() if payment.captured_at else "",
    )
    if not ok:
        raise HTTPException(502, "Failed to send email. Please try again shortly.")
    return {"ok": True, "sent_to": current_user.email}
