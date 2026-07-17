"""User-facing subscription status + payment history, and license-status check."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...database import get_db
from ...deps import get_current_user
from ...models import License, Payment, User

router = APIRouter()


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
            }
            for p in payments
        ],
    }
