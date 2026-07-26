"""Small standalone public endpoints: health ping + dev-only seed helper."""

from fastapi import APIRouter, HTTPException, Request

from ..avatars import AVATAR_GROUPS
from ..config import settings as app_settings
from ..geo import get_client_ip
from ..rate_limit_helper import require_rate_limit

router = APIRouter()


@router.get("/api/avatars")
async def get_avatars(request: Request):
    """Curated avatar catalog, grouped — used by the signup wizard and profile editor."""
    await require_rate_limit(f"avatars:{get_client_ip(request)}", 30, 60, "Too many requests. Please wait {retry_after} seconds.")
    return {"groups": AVATAR_GROUPS}


@router.post("/api/dev/seed-country")
async def dev_seed_country(country: str = "AQ"):
    """DEV ONLY — inserts a fake user with the given geo_country so map dots appear. Disabled in prod."""
    if app_settings.DEPLOYMENT_ENV != "test":
        raise HTTPException(status_code=404, detail="Not found")
    import uuid as _uuid
    from ..database import async_session
    from ..models import User
    async with async_session() as db:
        fake = User(
            id=_uuid.uuid4(),
            email=f"test-{_uuid.uuid4().hex[:8]}@dev.local",
            password_hash="dev",
            name="Dev Seed",
            geo_country=country.upper(),
        )
        db.add(fake)
        await db.commit()
    return {"status": "ok", "geo_country": country.upper()}


@router.post("/api/ping")
async def ping():
    """No-auth health check for frontend first-run connection test."""
    return {"status": "ok", "message": "Orieon backend is reachable"}
