"""Admin support: reviews, issue reports, support tickets."""

import logging
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ...database import get_db
from ...models import Device, IssueReport, License, Review, User
from ...r2 import presign_key, presign_stored_url

logger = logging.getLogger("orieon.admin")

router = APIRouter()

DEVICE_REMOVAL_CATEGORIES = {'lost_device', 'switch_device', 'broken_device'}


def _resolve_logs(logs: str | None) -> dict:
    """
    IssueReport.logs holds either raw log text (legacy submissions, stored inline
    in the DB) or an R2 key (current submissions — validated server-side, then
    uploaded to R2 by upload_log_text in POST /api/issues). R2 keys always start
    with "issues/logs/"; raw log text never does (it starts with a timestamped
    log line). Returns either the raw text or a presigned download URL for the
    admin panel to fetch.
    """
    if not logs:
        return {"logs_text": "", "logs_url": None, "logs_full_length": 0}
    if logs.startswith("issues/logs/"):
        return {"logs_text": None, "logs_url": presign_key(logs, expires_in=3600), "logs_full_length": None}
    return {"logs_text": logs, "logs_url": None, "logs_full_length": len(logs)}


# ── Reviews & Issues (admin view) ───────────────────────────────────────────


@router.get("/reviews")
async def get_reviews(db: AsyncSession = Depends(get_db), limit: int = Query(50, le=200)):
    result = await db.execute(select(Review).order_by(Review.created_at.desc()).limit(limit))
    reviews = result.scalars().all()
    return {
        "count": len(reviews),
        "reviews": [
            {
                "id": str(r.id),
                "device_id": r.device_id,
                "rating": r.rating,
                "review": r.review,
                "feedback": r.feedback,
                "created_at": r.created_at.isoformat() if r.created_at else None,
                "ip_address": r.ip_address,
            }
            for r in reviews
        ],
    }


@router.get("/issues")
async def get_issues(
    db: AsyncSession = Depends(get_db),
    resolved: bool = Query(None),
    ticket_only: bool = Query(False),   # True = support tickets only, False = all
    category: str = Query(None),        # filter by category e.g. lost_device
    limit: int = Query(50, le=200),
    offset: int = Query(0),
):
    """Get issue reports / support tickets. Use ticket_only=true for support tickets."""
    query = select(IssueReport).order_by(IssueReport.created_at.desc())
    if resolved is not None:
        query = query.where(IssueReport.resolved == resolved)
    if ticket_only:
        # Support tickets always have a ticket_id
        query = query.where(IssueReport.ticket_id != None)
    if category:
        query = query.where(IssueReport.category == category)
    result = await db.execute(query.offset(offset).limit(limit))
    issues = result.scalars().all()

    return {
        "count": len(issues),
        "issues": [
            {
                "id": str(i.id),
                "ticket_id": i.ticket_id or None,
                "is_support_ticket": bool(i.ticket_id),
                "user_id": str(i.user_id) if i.user_id else None,
                "user_email": i.user_email or "",
                "device_id": i.device_id,
                "category": i.category,
                "description": i.description,
                "context": i.context,
                "admin_notes": i.admin_notes or "",
                **{
                    k: (v[:500] if k == "logs_text" and v else v)
                    for k, v in _resolve_logs(i.logs).items()
                },
                "image_url": presign_stored_url(i.image_url),
                "created_at": i.created_at.isoformat() if i.created_at else None,
                "ip_address": i.ip_address,
                "resolved": i.resolved,
                "needs_device_removal": i.category in DEVICE_REMOVAL_CATEGORIES,
            }
            for i in issues
        ],
    }


class ResolveIssueRequest(BaseModel):
    admin_notes: str = ""
    # For device removal tickets — pass device_id to remove + plan duration for cooldown
    remove_device_id: str = ""       # DB Device.id to remove (optional)
    plan_duration_days: int = 365    # for cooldown calculation


@router.put("/issues/{issue_id}/resolve")
async def resolve_issue(
    issue_id: str,
    body: ResolveIssueRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Resolve an issue/ticket. If it's a device removal ticket and remove_device_id is provided,
    also removes the device and sets the cooldown on the user.
    """
    issue = await db.get(IssueReport, issue_id)
    if not issue:
        raise HTTPException(404, "Issue not found")

    issue.resolved = True
    if body.admin_notes:
        issue.admin_notes = body.admin_notes

    removed_device_info = None

    # If this is a device removal ticket and admin provided a device to remove
    if body.remove_device_id and issue.category in DEVICE_REMOVAL_CATEGORIES:
        result = await db.execute(select(Device).where(Device.id == body.remove_device_id))
        device = result.scalars().first()
        if device:
            user = await db.get(User, device.user_id)

            # Revoke active licenses for this device
            lic_result = await db.execute(
                select(License).where(
                    License.user_id == device.user_id,
                    License.hardware_id == device.hardware_id,
                    License.is_revoked == False,
                )
            )
            for lic in lic_result.scalars().all():
                lic.is_revoked = True

            # Set removal cooldown
            now = datetime.now(timezone.utc)
            cooldown_days = 30 if body.plan_duration_days <= 31 else 90
            if user:
                user.device_removal_locked_until = now + timedelta(days=cooldown_days)

            removed_device_info = {
                "hardware_id": device.hardware_id,
                "cooldown_days": cooldown_days,
            }
            issue.admin_notes = (issue.admin_notes or "") + f" | Device {device.hardware_id[:12]}... removed. Cooldown: {cooldown_days}d."

            await db.delete(device)
            logger.info(f"resolve_issue: removed device={body.remove_device_id} for ticket={issue.ticket_id} user={getattr(user, 'email', '?')}")

    await db.commit()
    return {"ok": True, "removed_device": removed_device_info}


@router.get("/issues/{issue_id}/logs")
async def get_issue_logs(issue_id: str, db: AsyncSession = Depends(get_db)):
    """Get full log contents for an issue report."""
    issue = await db.get(IssueReport, issue_id)
    if not issue:
        raise HTTPException(404, "Issue not found")
    return {
        "device_id": issue.device_id,
        "ticket_id": issue.ticket_id,
        **_resolve_logs(issue.logs),
        "image_url": presign_stored_url(issue.image_url),
    }


@router.get("/tickets")
async def get_support_tickets(
    db: AsyncSession = Depends(get_db),
    resolved: bool = Query(None),
    category: str = Query(None),
    limit: int = Query(50, le=200),
    offset: int = Query(0),
):
    """Shortcut: support tickets only (has ticket_id). Same as /issues?ticket_only=true."""
    query = select(IssueReport).where(IssueReport.ticket_id != None).order_by(IssueReport.created_at.desc())
    if resolved is not None:
        query = query.where(IssueReport.resolved == resolved)
    if category:
        query = query.where(IssueReport.category == category)

    total_result = await db.execute(select(func.count()).select_from(IssueReport).where(IssueReport.ticket_id != None))
    total = total_result.scalar()

    result = await db.execute(query.offset(offset).limit(limit))
    tickets = result.scalars().all()

    # For device removal tickets, also fetch user's registered devices
    ticket_list = []
    for t in tickets:
        entry = {
            "id": str(t.id),
            "ticket_id": t.ticket_id,
            "user_id": str(t.user_id) if t.user_id else None,
            "user_email": t.user_email or "",
            "category": t.category,
            "description": t.description,
            "admin_notes": t.admin_notes or "",
            "created_at": t.created_at.isoformat() if t.created_at else None,
            "resolved": t.resolved,
            "needs_device_removal": t.category in DEVICE_REMOVAL_CATEGORIES,
            "devices": [],
        }
        # For device removal tickets, fetch user's devices so admin can pick which to remove
        if t.category in DEVICE_REMOVAL_CATEGORIES and t.user_id:
            dev_result = await db.execute(
                select(Device).where(Device.user_id == t.user_id).order_by(Device.last_seen.desc())
            )
            entry["devices"] = [
                {
                    "id": str(d.id),
                    "hardware_id": d.hardware_id,
                    "hardware_id_short": f"{d.hardware_id[:10]}...{d.hardware_id[-6:]}",
                    "cpu_model": d.cpu_model or "Unknown",
                    "last_seen": d.last_seen.isoformat() if d.last_seen else None,
                    "registered_at": d.registered_at.isoformat() if d.registered_at else None,
                }
                for d in dev_result.scalars().all()
            ]
        ticket_list.append(entry)

    return {"total": total, "count": len(ticket_list), "tickets": ticket_list}
