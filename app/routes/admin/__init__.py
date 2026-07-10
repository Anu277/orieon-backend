"""Admin routes: metrics, user management, code generation, settings, notifications."""

from fastapi import APIRouter, Depends

from ...deps import require_admin
from . import (
    audit,
    licensing,
    metrics,
    security_alerts,
    sessions,
    settings_content,
    support,
    users_devices,
)

router = APIRouter(
    prefix="/api/admin", tags=["admin"], dependencies=[Depends(require_admin)]
)

router.include_router(sessions.router)
router.include_router(audit.router)
router.include_router(metrics.router)
router.include_router(users_devices.router)
router.include_router(licensing.router)
router.include_router(security_alerts.router)
router.include_router(support.router)
router.include_router(settings_content.router)
