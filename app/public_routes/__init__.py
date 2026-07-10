"""Aggregates all standalone public (non-prefixed) route modules into one router."""

from fastapi import APIRouter

from . import contact, downloads, misc, notify, plans, site_content, stats

router = APIRouter()
router.include_router(site_content.router)
router.include_router(stats.router)
router.include_router(downloads.router)
router.include_router(contact.router)
router.include_router(plans.router)
router.include_router(notify.router)
router.include_router(misc.router)
