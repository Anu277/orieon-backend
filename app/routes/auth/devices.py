"""Device management: naming, listing, removal requests, benchmark data."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...database import get_db
from ...geo import geolocate_ip
from ...deps import get_current_user, get_max_devices
from ...email_service import send_new_device_email
from ...models import Device, DeviceRemovalRequest, User
from .schemas import (
    DeviceRemovalRequestBody,
    SaveBenchmarkRequest,
    SkipDeviceNameRequest,
    UpdateDeviceNameRequest,
)

router = APIRouter()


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

    from ...discord import alert_device_removal_request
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
