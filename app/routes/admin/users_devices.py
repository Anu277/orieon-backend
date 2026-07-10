"""Admin user/device management: listing, benchmarks, block/unblock, device removal."""

import logging
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ...database import get_db
from ...deps import require_admin, log_admin_action
from ...models import (
    BenchmarkResult,
    Device,
    DeviceRemovalRequest,
    License,
    User,
)

logger = logging.getLogger("orieon.admin")

router = APIRouter()


@router.get("/users/{user_id}/benchmark")
async def get_user_benchmark(user_id: str, db: AsyncSession = Depends(get_db)):
    """Get benchmark results for a specific user."""
    from ...models import BenchmarkResult, Device
    # Find all devices for this user
    dev_result = await db.execute(select(Device).where(Device.user_id == user_id))
    devices = dev_result.scalars().all()
    hw_ids = [d.hardware_id for d in devices if d.hardware_id]
    if not hw_ids:
        return {"benchmarks": []}

    bench_result = await db.execute(
        select(BenchmarkResult)
        .where(BenchmarkResult.hardware_id.in_(hw_ids))
        .order_by(BenchmarkResult.benchmark_date.desc())
    )
    benchmarks = bench_result.scalars().all()
    out = []
    for b in benchmarks:
        r = b.results or {}
        out.append({
            "hardware_id": b.hardware_id[:12] + "...",
            "cpu_model": r.get("cpu_model", ""),
            "gpu_name": r.get("gpu_name", ""),
            "gpu_vram_mb": r.get("gpu_vram_mb", 0),
            "ram_mb": r.get("ram_mb", 0),
            "device_model": r.get("device_model", ""),
            "whisper_small_rtf": b.whisper_small_rtf,
            "whisper_small_cpu_rtf": r.get("whisper_small_cpu_rtf"),
            "whisper_small_gpu_rtf": r.get("whisper_small_gpu_rtf"),
            "whisper_large_cpu_rtf": r.get("whisper_large_cpu_rtf"),
            "whisper_large_gpu_rtf": r.get("whisper_large_gpu_rtf"),
            "whisper_medium_rtf": r.get("whisper_medium_rtf"),
            "llm_tokens_per_sec": r.get("llm_tokens_per_sec"),
            "translate_sentences_per_sec": r.get("translate_sentences_per_sec"),
            "benchmark_date": b.benchmark_date.isoformat() if b.benchmark_date else None,
        })
    return {"benchmarks": out}


@router.get("/users")
async def list_users(
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=200),
    search: str = Query(""),
    tier: str = Query(""),
    db: AsyncSession = Depends(get_db),
):
    query = select(User)
    if search:
        # Escape LIKE wildcards to prevent wildcard injection (%, _)
        safe_search = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        query = query.where(User.email.ilike(f"%{safe_search}%"))

    # Count total
    count_q = select(func.count()).select_from(query.subquery())
    total = (await db.execute(count_q)).scalar()

    # Paginate
    query = (
        query.order_by(User.created_at.desc())
        .offset((page - 1) * per_page)
        .limit(per_page)
    )
    result = await db.execute(query)
    users = result.scalars().all()

    user_list = []
    for u in users:
        # Get latest license
        lic_result = await db.execute(
            select(License)
            .where(License.user_id == u.id, License.is_revoked == False)
            .order_by(License.expires_at.desc())
            .limit(1)
        )
        lic = lic_result.scalar_one_or_none()

        if tier and lic and lic.tier != tier:
            continue
        if tier and lic is None:
            continue

        dev_count = (await db.execute(
            select(func.count()).select_from(Device).where(Device.user_id == u.id)
        )).scalar() or 0

        user_list.append(
            {
                "id": str(u.id),
                "email": u.email,
                "name": u.name,
                "country": u.country,
                "email_verified": u.email_verified,
                "first_login": u.first_login.isoformat() if u.first_login else None,
                "last_login": u.last_login.isoformat() if u.last_login else None,
                "signup_ip": u.signup_ip,
                "last_login_ip": u.last_login_ip,
                "geo_country": u.geo_country or u.country or "",
                "geo_city": u.geo_city,
                "created_at": u.created_at.isoformat() if u.created_at else None,
                "license_tier": lic.tier if lic else None,
                "license_expires": lic.expires_at.isoformat() if lic else None,
                "license_days_left": max(0, (lic.expires_at.replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days) if lic and lic.expires_at else None,
                "devices_count": dev_count,
            }
        )

    return {"total": total, "page": page, "per_page": per_page, "users": user_list}


# ── Devices (with subscription status) ──────────────────────────────────────


@router.get("/devices")
async def get_devices(
    db: AsyncSession = Depends(get_db),
    user_id: str = Query(None),
    hardware_id: str = Query(None),
    limit: int = Query(50, le=200),
):
    """View devices with their active subscription status."""
    query = select(Device).order_by(Device.last_seen.desc())
    if user_id:
        query = query.where(Device.user_id == user_id)
    if hardware_id:
        query = query.where(Device.hardware_id == hardware_id)
    result = await db.execute(query.limit(limit))
    devices = result.scalars().all()

    now = datetime.now(timezone.utc)

    # Batch-fetch the best active license per user (account-level, premium over free_trial).
    # Avoids one query per device when a user has several devices.
    from sqlalchemy import case as sa_case
    user_ids = list({d.user_id for d in devices})
    best_lic_by_user: dict = {}
    if user_ids:
        lic_rows = await db.execute(
            select(License).where(
                License.user_id.in_(user_ids),
                License.is_revoked == False,
                License.expires_at > now,
            ).order_by(
                sa_case((License.tier != "free_trial", 0), else_=1),
                License.expires_at.desc(),
            )
        )
        for lic in lic_rows.scalars().all():
            # First seen per user wins (ordering already puts the best license first)
            best_lic_by_user.setdefault(lic.user_id, lic)

    device_list = []
    for d in devices:
        active_lic = best_lic_by_user.get(d.user_id)

        # Get user email
        user = await db.get(User, d.user_id)

        device_list.append({
            "id": str(d.id),
            "user_id": str(d.user_id),
            "user_email": user.email if user else "",
            "hardware_id": d.hardware_id,
            "device_name": d.device_name,
            "cpu_model": d.cpu_model,
            "gpu_name": d.gpu_name,
            "ram_mb": d.ram_mb,
            "last_seen": d.last_seen.isoformat() if d.last_seen else None,
            "last_ip": d.last_ip,
            "registered_at": d.registered_at.isoformat() if d.registered_at else None,
            # Subscription status
            "subscribed": active_lic is not None,
            "subscription_tier": active_lic.tier if active_lic else None,
            "subscription_expires": active_lic.expires_at.isoformat() if active_lic else None,
        })

    return {"count": len(device_list), "devices": device_list}


class AdminRemoveDeviceRequest(BaseModel):
    ticket_id: str = ""   # reference support ticket
    plan_duration_days: int = 365  # used to determine cooldown period


@router.delete("/devices/{device_id}")
async def admin_remove_device(
    device_id: str,
    body: AdminRemoveDeviceRequest,
    db: AsyncSession = Depends(get_db),
    _=Depends(require_admin),
):
    """
    Admin removes a device after reviewing support ticket.
    Sets a removal cooldown on the user:
      - Plan <= 31 days (monthly): locked for 30 days
      - Plan > 31 days (yearly/longer): locked for 90 days
    """
    result = await db.execute(select(Device).where(Device.id == device_id))
    device = result.scalars().first()
    if not device:
        raise HTTPException(404, "Device not found")

    user = await db.get(User, device.user_id)
    if not user:
        raise HTTPException(404, "User not found")

    # Revoke any active license for this device
    lic_result = await db.execute(
        select(License).where(
            License.user_id == device.user_id,
            License.hardware_id == device.hardware_id,
            License.is_revoked == False,
        )
    )
    for lic in lic_result.scalars().all():
        lic.is_revoked = True
        logger.info(f"admin_remove_device: revoked license={lic.id} hardware={device.hardware_id} user={user.email}")

    # Set removal cooldown based on plan duration
    now = datetime.now(timezone.utc)
    cooldown_days = 30 if body.plan_duration_days <= 31 else 90
    user.device_removal_locked_until = now + timedelta(days=cooldown_days)

    # Mark support ticket as resolved if provided
    if body.ticket_id:
        from sqlalchemy import select as sa_select
        from ...models import IssueReport
        ticket_result = await db.execute(
            sa_select(IssueReport).where(IssueReport.ticket_id == body.ticket_id)
        )
        ticket = ticket_result.scalars().first()
        if ticket:
            ticket.resolved = True
            ticket.admin_notes = f"Device {device.hardware_id[:12]}... removed. Cooldown set for {cooldown_days} days."

    await db.delete(device)
    await db.commit()

    logger.info(
        f"admin_remove_device: removed device={device_id} hardware={device.hardware_id} "
        f"user={user.email} cooldown={cooldown_days}d ticket={body.ticket_id or 'none'}"
    )

    return {
        "success": True,
        "removed_hardware_id": device.hardware_id,
        "user_email": user.email,
        "cooldown_days": cooldown_days,
        "locked_until": user.device_removal_locked_until.isoformat(),
    }


# ── Device Removal Requests ──────────────────────────────────────────────────

@router.get("/device-removal-requests")
async def admin_list_device_removal_requests(
    status: str = Query("pending", pattern="^(pending|approved|rejected|all)$"),
    db: AsyncSession = Depends(get_db),
):
    """List device removal requests, optionally filtered by status."""
    q = select(DeviceRemovalRequest, User).join(User, DeviceRemovalRequest.user_id == User.id)
    if status != "all":
        q = q.where(DeviceRemovalRequest.status == status)
    q = q.order_by(DeviceRemovalRequest.created_at.desc())
    result = await db.execute(q)
    rows = result.all()
    return {
        "requests": [
            {
                "id": str(r.DeviceRemovalRequest.id),
                "device_id": str(r.DeviceRemovalRequest.device_id),
                "device_name": r.DeviceRemovalRequest.device_name,
                "hardware_id": r.DeviceRemovalRequest.hardware_id,
                "reason": r.DeviceRemovalRequest.reason,
                "status": r.DeviceRemovalRequest.status,
                "admin_note": r.DeviceRemovalRequest.admin_note or "",
                "created_at": r.DeviceRemovalRequest.created_at.isoformat() if r.DeviceRemovalRequest.created_at else None,
                "resolved_at": r.DeviceRemovalRequest.resolved_at.isoformat() if r.DeviceRemovalRequest.resolved_at else None,
                "user_email": r.User.email,
                "user_name": r.User.name,
            }
            for r in rows
        ]
    }


class ResolveRemovalRequest(BaseModel):
    action: str  # "approve" or "reject"
    admin_note: str = ""
    plan_duration_days: float = 365  # for cooldown calculation on approve


@router.post("/device-removal-requests/{request_id}/resolve")
async def admin_resolve_device_removal_request(
    request_id: str,
    body: ResolveRemovalRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    admin=Depends(require_admin),
):
    """Approve or reject a device removal request."""
    if body.action not in ("approve", "reject"):
        raise HTTPException(400, "action must be 'approve' or 'reject'")

    result = await db.execute(
        select(DeviceRemovalRequest).where(DeviceRemovalRequest.id == request_id)
    )
    req = result.scalar_one_or_none()
    if not req:
        raise HTTPException(404, "Request not found")
    if req.status != "pending":
        raise HTTPException(409, "Request already resolved")

    now = datetime.now(timezone.utc)
    req.status = "approved" if body.action == "approve" else "rejected"
    req.admin_note = body.admin_note
    req.resolved_at = now

    if body.action == "approve":
        # Remove the device and revoke its license (reuse existing logic)
        device_result = await db.execute(select(Device).where(Device.id == req.device_id))
        device = device_result.scalar_one_or_none()

        if device:
            user = await db.get(User, req.user_id)
            # Revoke active licenses for this device
            lic_result = await db.execute(
                select(License).where(
                    License.user_id == req.user_id,
                    License.hardware_id == device.hardware_id,
                    License.is_revoked == False,
                )
            )
            for lic in lic_result.scalars().all():
                lic.is_revoked = True

            # Set cooldown
            cooldown_days = 30 if body.plan_duration_days <= 31 else 90
            if user:
                user.device_removal_locked_until = now + timedelta(days=cooldown_days)

            await db.delete(device)

    await db.commit()

    await log_admin_action(
        db=db,
        action=f"device_removal_{body.action}",
        details=f"request={request_id} device={req.device_name} note={body.admin_note[:100]}",
        ip=request.client.host if request.client else "",
    )

    return {"success": True, "status": req.status}


# ── User & Device Management ────────────────────────────────────────────────


@router.put("/users/{user_id}/block")
async def block_user(user_id: str, request: Request = None, db: AsyncSession = Depends(get_db)):
    """Block a user — prevents login on all devices."""
    user = await db.get(User, user_id)
    if not user:
        raise HTTPException(404, "User not found")
    user.is_blocked = True
    await db.commit()
    await log_admin_action(request, "user_blocked", f"User {user.email} blocked", db)
    return {"ok": True, "user_email": user.email, "blocked": True}


@router.put("/users/{user_id}/unblock")
async def unblock_user(user_id: str, request: Request = None, db: AsyncSession = Depends(get_db)):
    """Unblock a user."""
    user = await db.get(User, user_id)
    if not user:
        raise HTTPException(404, "User not found")
    user.is_blocked = False
    await db.commit()
    await log_admin_action(request, "user_unblocked", f"User {user.email} unblocked", db)
    return {"ok": True, "user_email": user.email, "blocked": False}


@router.put("/devices/{device_id}/block")
async def block_device(device_id: str, request: Request = None, db: AsyncSession = Depends(get_db)):
    """Block a specific device — prevents login on this device only."""
    device = await db.get(Device, device_id)
    if not device:
        raise HTTPException(404, "Device not found")
    device.is_blocked = True
    await db.commit()
    await log_admin_action(request, "device_blocked", f"Device {device.hardware_id[:16]}… blocked", db)
    return {"ok": True, "hardware_id": device.hardware_id, "blocked": True}


@router.put("/devices/{device_id}/unblock")
async def unblock_device(device_id: str, request: Request = None, db: AsyncSession = Depends(get_db)):
    """Unblock a device."""
    device = await db.get(Device, device_id)
    if not device:
        raise HTTPException(404, "Device not found")
    device.is_blocked = False
    await db.commit()
    await log_admin_action(request, "device_unblocked", f"Device {device.hardware_id[:16]}… unblocked", db)
    return {"ok": True, "hardware_id": device.hardware_id, "blocked": False}
