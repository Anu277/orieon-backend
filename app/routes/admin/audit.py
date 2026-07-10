"""Admin audit log: get/delete/clear."""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ...database import get_db
from ...models import AdminAuditLog

router = APIRouter()


@router.get("/audit-log")
async def get_audit_log(
    limit: int = Query(50, le=500),
    db: AsyncSession = Depends(get_db),
):
    """View admin action audit trail."""
    result = await db.execute(
        select(AdminAuditLog)
        .where(AdminAuditLog.is_deleted == False)
        .order_by(AdminAuditLog.created_at.desc())
        .limit(limit)
    )
    logs = result.scalars().all()
    return {
        "logs": [
            {
                "id": str(l.id),
                "action": l.action,
                "endpoint": l.endpoint,
                "details": l.details,
                "ip_address": l.ip_address,
                "created_at": l.created_at.isoformat() if l.created_at else None,
            }
            for l in logs
        ]
    }


@router.delete("/audit-log/{log_id}")
async def delete_audit_log_entry(log_id: str, db: AsyncSession = Depends(get_db)):
    """Soft-delete a single audit log entry (preserves forensic record)."""
    import uuid as _uuid
    try:
        uid = _uuid.UUID(log_id)
    except ValueError:
        raise HTTPException(400, "Invalid log ID")
    log = await db.get(AdminAuditLog, uid)
    if not log:
        raise HTTPException(404, "Log entry not found")
    log.is_deleted = True
    await db.commit()
    return {"ok": True}


@router.delete("/audit-log")
async def clear_all_audit_logs(db: AsyncSession = Depends(get_db)):
    """Soft-delete all audit log entries (preserves forensic record)."""
    from sqlalchemy import update as sa_update
    result = await db.execute(
        sa_update(AdminAuditLog)
        .where(AdminAuditLog.is_deleted == False)
        .values(is_deleted=True)
    )
    await db.commit()
    return {"ok": True, "deleted": result.rowcount}
