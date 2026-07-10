"""Admin metrics and analytics dashboards."""

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ...database import get_db
from ...models import Device, License, Telemetry, User

router = APIRouter()


@router.get("/metrics")
async def get_metrics(db: AsyncSession = Depends(get_db)):
    now = datetime.now(timezone.utc)
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    week_ago = now - timedelta(days=7)
    month_ago = now - timedelta(days=30)

    total_users = (await db.execute(select(func.count()).select_from(User))).scalar()
    active_today = (
        await db.execute(
            select(func.count()).select_from(User).where(User.last_login >= today_start)
        )
    ).scalar()
    active_week = (
        await db.execute(
            select(func.count()).select_from(User).where(User.last_login >= week_ago)
        )
    ).scalar()
    active_month = (
        await db.execute(
            select(func.count()).select_from(User).where(User.last_login >= month_ago)
        )
    ).scalar()
    devices_count = (
        await db.execute(select(func.count()).select_from(Device))
    ).scalar()

    premium_count = (
        await db.execute(
            select(func.count())
            .select_from(License)
            .where(
                License.tier == "premium",
                License.is_revoked == False,
                License.expires_at > now,
            )
        )
    ).scalar()
    trial_count = (
        await db.execute(
            select(func.count())
            .select_from(License)
            .where(
                License.tier == "free_trial",
                License.is_revoked == False,
                License.expires_at > now,
            )
        )
    ).scalar()
    expired_trial = (
        await db.execute(
            select(func.count())
            .select_from(License)
            .where(
                License.tier == "free_trial",
                License.is_original == True,
                License.expires_at <= now,
            )
        )
    ).scalar()

    # Daily active users (last 30 days) — single query instead of 30 loops
    from sqlalchemy import text, cast, Date
    thirty_days_ago = today_start - timedelta(days=30)
    dau_result = await db.execute(
        text("""
            SELECT date_trunc('day', last_login)::date AS day, COUNT(*) AS count
            FROM users
            WHERE last_login >= :start
            GROUP BY day
            ORDER BY day DESC
        """),
        {"start": thirty_days_ago},
    )
    dau_map = {str(r.day): r.count for r in dau_result}
    daily_active = [
        {"date": (today_start - timedelta(days=i)).strftime("%Y-%m-%d"), "count": dau_map.get((today_start - timedelta(days=i)).strftime("%Y-%m-%d"), 0)}
        for i in range(30)
    ]

    # Database storage stats
    from sqlalchemy import text
    db_size = {}
    try:
        # Total database size
        total_size = (await db.execute(text(
            "SELECT pg_size_pretty(pg_database_size(current_database())) AS size"
        ))).scalar()
        db_size["total"] = total_size

        # Per-table sizes (top tables by size)
        table_sizes_result = await db.execute(text("""
            SELECT
                relname AS table_name,
                pg_size_pretty(pg_total_relation_size(relid)) AS total_size,
                pg_total_relation_size(relid) AS size_bytes,
                n_live_tup AS row_count
            FROM pg_stat_user_tables
            ORDER BY pg_total_relation_size(relid) DESC
            LIMIT 20
        """))
        db_size["tables"] = [
            {"table": r.table_name, "size": r.total_size, "size_bytes": r.size_bytes, "rows": r.row_count}
            for r in table_sizes_result
        ]
    except Exception:
        db_size = {"total": "unknown", "tables": []}

    return {
        "total_users": total_users,
        "active_today": active_today,
        "active_this_week": active_week,
        "active_this_month": active_month,
        "devices_registered": devices_count,
        "premium_users": premium_count,
        "trial_users": trial_count,
        "expired_trial_users": expired_trial,
        "daily_active": daily_active,
        "database": db_size,
    }


@router.get("/analytics")
async def get_analytics(db: AsyncSession = Depends(get_db)):
    """Google Analytics-style breakdown: countries, devices, OS, screens, etc."""

    # Top countries
    countries = (await db.execute(
        select(User.geo_country, func.count().label("count"))
        .where(User.geo_country != "", User.geo_country.isnot(None))
        .group_by(User.geo_country)
        .order_by(func.count().desc())
        .limit(20)
    )).all()

    # Top cities
    cities = (await db.execute(
        select(User.geo_city, User.geo_country, func.count().label("count"))
        .where(User.geo_city != "", User.geo_city.isnot(None))
        .group_by(User.geo_city, User.geo_country)
        .order_by(func.count().desc())
        .limit(20)
    )).all()

    # Top GPUs (from devices table)
    gpus = (await db.execute(
        select(Device.gpu_name, func.count().label("count"))
        .where(Device.gpu_name != "", Device.gpu_name.isnot(None))
        .group_by(Device.gpu_name)
        .order_by(func.count().desc())
        .limit(15)
    )).all()

    # Top CPUs
    cpus = (await db.execute(
        select(Device.cpu_model, func.count().label("count"))
        .where(Device.cpu_model != "", Device.cpu_model.isnot(None))
        .group_by(Device.cpu_model)
        .order_by(func.count().desc())
        .limit(15)
    )).all()

    # RAM distribution
    from sqlalchemy import case as sa_case
    ram_buckets = (await db.execute(
        select(
            sa_case(
                (Device.ram_mb < 4096, "< 4 GB"),
                (Device.ram_mb < 8192, "4-8 GB"),
                (Device.ram_mb < 16384, "8-16 GB"),
                (Device.ram_mb < 32768, "16-32 GB"),
                else_="32+ GB",
            ).label("bucket"),
            func.count().label("count"),
        )
        .where(Device.ram_mb > 0)
        .group_by("bucket")
        .order_by(func.count().desc())
    )).all()

    # Recent telemetry — extract screen, OS, timezone, language from payload
    from sqlalchemy.dialects.postgresql import JSONB as PG_JSONB
    recent_events = (await db.execute(
        select(Telemetry.payload)
        .where(Telemetry.event_type == "app_start")
        .order_by(Telemetry.server_date.desc())
        .limit(500)
    )).scalars().all()

    # Aggregate screen resolutions, timezones, languages from recent pings
    screens: dict[str, int] = {}
    timezones: dict[str, int] = {}
    languages: dict[str, int] = {}
    os_versions: dict[str, int] = {}
    app_versions: dict[str, int] = {}

    for payload in recent_events:
        if not payload or not isinstance(payload, dict):
            continue
        system = payload.get("system", {})
        if not system:
            continue

        # Screen
        sw = system.get("screen_width", 0)
        sh = system.get("screen_height", 0)
        if sw and sh:
            key = f"{sw}x{sh}"
            screens[key] = screens.get(key, 0) + 1

        # Timezone
        tz = system.get("timezone", "")
        if tz:
            timezones[tz] = timezones.get(tz, 0) + 1

        # Language
        lang = system.get("display_language", "")
        if lang:
            languages[lang] = languages.get(lang, 0) + 1

        # OS version
        osv = system.get("os_version", "")
        if osv:
            os_versions[osv] = os_versions.get(osv, 0) + 1

        # App version
        av = payload.get("app_version", "")
        if av:
            app_versions[av] = app_versions.get(av, 0) + 1

    def sorted_dict(d: dict, limit: int = 15) -> list:
        return [{"name": k, "count": v} for k, v in sorted(d.items(), key=lambda x: -x[1])[:limit]]

    return {
        "countries": [{"country": r.geo_country, "count": r.count} for r in countries],
        "cities": [{"city": r.geo_city, "country": r.geo_country, "count": r.count} for r in cities],
        "gpus": [{"name": r.gpu_name, "count": r.count} for r in gpus],
        "cpus": [{"name": r.cpu_model, "count": r.count} for r in cpus],
        "ram": [{"bucket": r.bucket, "count": r.count} for r in ram_buckets],
        "screens": sorted_dict(screens),
        "timezones": sorted_dict(timezones),
        "languages": sorted_dict(languages),
        "os_versions": sorted_dict(os_versions),
        "app_versions": sorted_dict(app_versions),
    }
