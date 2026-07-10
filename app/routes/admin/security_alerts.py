"""Admin security alerts: get/legend/repeat-offenders/resolve."""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ...database import get_db
from ...models import Device, License, SecurityAlert, User

router = APIRouter()


@router.get("/security-alerts")
async def get_security_alerts(
    db: AsyncSession = Depends(get_db),
    severity: str = Query(None),
    alert_type: str = Query(None),
    resolved: bool = Query(None),
    limit: int = Query(50, le=200),
):
    """View security alerts enriched with user/device info via hardware_id join."""
    from sqlalchemy.orm import aliased
    query = select(SecurityAlert).order_by(SecurityAlert.created_at.desc())
    if severity:
        query = query.where(SecurityAlert.severity == severity)
    if alert_type:
        query = query.where(SecurityAlert.alert_type == alert_type)
    if resolved is not None:
        query = query.where(SecurityAlert.resolved == resolved)
    query = query.limit(limit)

    result = await db.execute(query)
    alerts = result.scalars().all()

    # Collect unique hardware_ids to batch-lookup device + user info
    hw_ids = {a.device_id for a in alerts if a.device_id}
    device_map: dict[str, dict] = {}
    if hw_ids:
        dev_result = await db.execute(
            select(Device, User)
            .join(User, Device.user_id == User.id)
            .where(Device.hardware_id.in_(hw_ids))
        )
        for dev, user in dev_result.all():
            if dev.hardware_id not in device_map:
                device_map[dev.hardware_id] = {
                    "email": user.email,
                    "user_name": user.name or "",
                    "device_name": dev.device_name or "",
                    "cpu": dev.cpu_model or "",
                    "gpu": dev.gpu_name or "",
                    "country": user.geo_country or user.country or "",
                    "city": user.geo_city or "",
                }

        # Also fetch the active license tier per hardware_id
        lic_result = await db.execute(
            select(License.hardware_id, License.tier, License.expires_at)
            .where(License.hardware_id.in_(hw_ids))
            .where(License.is_revoked == False)
            .order_by(License.expires_at.desc())
        )
        for hw_id, tier, expires_at in lic_result.all():
            if hw_id in device_map and "plan" not in device_map[hw_id]:
                device_map[hw_id]["plan"] = tier or ""
                device_map[hw_id]["plan_expiry"] = expires_at.isoformat() if expires_at else None

    return {
        "count": len(alerts),
        "alerts": [
            {
                "id": str(a.id),
                "alert_type": a.alert_type,
                "severity": a.severity,
                "source_ip": a.source_ip,
                "device_id": a.device_id,
                "endpoint": a.endpoint,
                "details": a.details,
                "request_body": a.request_body,
                "created_at": a.created_at.isoformat() if a.created_at else None,
                "resolved": a.resolved,
                # enriched
                **(device_map.get(a.device_id, {}) if a.device_id else {}),
            }
            for a in alerts
        ],
    }


@router.get("/security-alerts/legend")
async def security_alerts_legend():
    """Explains every alert type, severity level, and what action to take."""
    return {
        "alert_types": {
            "tampered_signature": {
                "severity": "critical",
                "meaning": "The HMAC signature on a request (review/issue) was invalid. Someone modified the request between the app and server.",
                "causes": [
                    "Cracked/modified version of Orieon",
                    "Man-in-the-middle attack intercepting requests",
                    "Someone crafting fake API requests manually",
                ],
                "action": "Check device_id. If same device repeats — revoke their license. If different devices from same IP — potential attacker.",
            },
            "expired_replay": {
                "severity": "high",
                "meaning": "A signed request arrived with a timestamp outside the allowed window (>60 seconds old). Someone may be replaying captured requests.",
                "causes": [
                    "User's system clock is badly out of sync (harmless)",
                    "Captured network traffic being replayed (attack)",
                    "Slow network caused the request to arrive late (harmless)",
                ],
                "action": "One-off = harmless clock drift, ignore. Repeated from same device/IP = replay attack, revoke license.",
            },
            "rate_limit": {
                "severity": "medium",
                "meaning": "A device or IP exceeded the allowed number of requests in a time window. Already blocked automatically.",
                "causes": [
                    "Bot/scraper hitting your API",
                    "Brute-force attempt (automated)",
                    "Buggy client sending duplicate requests (harmless)",
                ],
                "action": "Already handled — requests are rejected. Monitor if same IP persists across days. Usually safe to ignore.",
            },
            "brute_force": {
                "severity": "medium to high",
                "meaning": "Multiple failed login/verification attempts from the same IP or email. Someone is guessing passwords or verification codes.",
                "causes": [
                    "User forgot their password and keeps trying (harmless)",
                    "Automated credential stuffing attack",
                    "Verification code guessing (6-digit = 1M combos, rate limit makes this impractical)",
                ],
                "action": "Medium = user struggling, ignore. High (5+ attempts) = potential attack. Check if the email is a real user. Rate limiter already blocks them.",
            },
            "admin_auth_failure": {
                "severity": "high",
                "meaning": "Failed login attempt to the admin panel. Someone tried to access your admin dashboard with wrong credentials.",
                "causes": [
                    "You mistyped your own password",
                    "Someone discovered /api/admin/login and is trying to break in",
                ],
                "action": "If it's your own IP — ignore. Unknown IP with repeated attempts = attacker probing your admin panel. Consider enabling 2FA.",
            },
            "client_tamper": {
                "severity": "critical",
                "meaning": "The Orieon desktop app itself detected tampering and reported it. The app's integrity checks found something wrong.",
                "causes": [
                    "User modified app files (cracking attempt)",
                    "Antivirus quarantined/modified a file (false positive)",
                    "DevTools were opened in production build",
                    "App binary was patched or replaced",
                ],
                "action": "Check the 'reason' field in details. DevTools = curiosity (low risk). Modified binary = cracking attempt, revoke license.",
            },
        },
        "severity_levels": {
            "critical": {
                "color": "#FF0000",
                "meaning": "Active attack or confirmed tampering. Requires immediate attention.",
                "examples": ["tampered_signature", "client_tamper"],
            },
            "high": {
                "color": "#FF8C00",
                "meaning": "Suspicious activity that could be an attack. Review within 24 hours.",
                "examples": ["expired_replay", "admin_auth_failure", "brute_force (repeated)"],
            },
            "medium": {
                "color": "#FFD700",
                "meaning": "Automated protection triggered. Usually safe to ignore unless pattern repeats.",
                "examples": ["rate_limit", "brute_force (single)"],
            },
        },
        "quick_guide": {
            "1_check_count": "Use /security-alerts/repeat-offenders to find devices/IPs with multiple alerts",
            "2_investigate": "Same device + critical alerts = cracked app. Same IP + many alerts = attacker.",
            "3_take_action": "Revoke license via PUT /api/admin/license/{id} or just monitor.",
            "4_resolve": "Mark handled alerts as resolved via PUT /api/admin/security-alerts/{id}/resolve",
        },
    }


@router.get("/security-alerts/repeat-offenders")
async def repeat_offenders(db: AsyncSession = Depends(get_db), min_count: int = Query(2, ge=1)):
    """Group security alerts by device_id and source_ip to find repeat offenders."""

    # Group by device_id (where not empty)
    device_query = (
        select(
            SecurityAlert.device_id,
            func.count().label("alert_count"),
            func.max(SecurityAlert.created_at).label("last_seen"),
            func.array_agg(SecurityAlert.alert_type.distinct()).label("alert_types"),
            func.max(SecurityAlert.severity).label("max_severity"),
        )
        .where(SecurityAlert.device_id != "", SecurityAlert.device_id.isnot(None))
        .group_by(SecurityAlert.device_id)
        .having(func.count() >= min_count)
        .order_by(func.count().desc())
        .limit(50)
    )
    device_result = await db.execute(device_query)
    device_rows = device_result.all()

    # Group by source_ip
    ip_query = (
        select(
            SecurityAlert.source_ip,
            func.count().label("alert_count"),
            func.max(SecurityAlert.created_at).label("last_seen"),
            func.array_agg(SecurityAlert.alert_type.distinct()).label("alert_types"),
            func.max(SecurityAlert.severity).label("max_severity"),
        )
        .where(SecurityAlert.source_ip != "", SecurityAlert.source_ip.isnot(None))
        .group_by(SecurityAlert.source_ip)
        .having(func.count() >= min_count)
        .order_by(func.count().desc())
        .limit(50)
    )
    ip_result = await db.execute(ip_query)
    ip_rows = ip_result.all()

    return {
        "by_device": [
            {
                "device_id": r.device_id,
                "alert_count": r.alert_count,
                "last_seen": r.last_seen.isoformat() if r.last_seen else None,
                "alert_types": r.alert_types or [],
                "max_severity": r.max_severity,
            }
            for r in device_rows
        ],
        "by_ip": [
            {
                "source_ip": r.source_ip,
                "alert_count": r.alert_count,
                "last_seen": r.last_seen.isoformat() if r.last_seen else None,
                "alert_types": r.alert_types or [],
                "max_severity": r.max_severity,
            }
            for r in ip_rows
        ],
    }


@router.put("/security-alerts/{alert_id}/resolve")
async def resolve_alert(alert_id: str, db: AsyncSession = Depends(get_db)):
    alert = await db.get(SecurityAlert, alert_id)
    if not alert:
        raise HTTPException(404, "Alert not found")
    alert.resolved = True
    await db.commit()
    return {"ok": True}
