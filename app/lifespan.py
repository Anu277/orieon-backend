"""FastAPI lifespan: RSA key check, DB connect/migrate, default settings/plans/admin seeding."""

import asyncio
import logging

from contextlib import asynccontextmanager

from fastapi import FastAPI
from sqlalchemy import text

from .config import settings as app_settings
from .database import Base, engine
from .models import AdminUser, Plan, Setting

logger = logging.getLogger("orieon")


def _ensure_rsa_keys():
    """Validate RSA keys are set in environment variables. Raises on startup if missing."""
    if not app_settings.RSA_PRIVATE_KEY or not app_settings.RSA_PUBLIC_KEY:
        raise RuntimeError(
            "FATAL: RSA_PRIVATE_KEY and RSA_PUBLIC_KEY must be set in .env.\n"
            "Generate once with:\n"
            "  python -c \"from cryptography.hazmat.primitives.asymmetric import rsa; "
            "from cryptography.hazmat.primitives import serialization; "
            "k=rsa.generate_private_key(65537,2048); "
            "print(k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.TraditionalOpenSSL,serialization.NoEncryption()).decode()); "
            "print(k.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode())\"\n"
            "Then paste the PEM values into .env (replace newlines with \\n)."
        )
    logger.info("RSA keys loaded from environment variables.")


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Ensure RSA keys exist before anything else
    _ensure_rsa_keys()

    # Validate production secrets before anything else
    app_settings.validate_production()

    # Validate CORS origins are not empty
    origins = [o.strip() for o in app_settings.CORS_ORIGINS.split(",") if o.strip()]
    if not origins:
        raise RuntimeError("FATAL: CORS_ORIGINS is empty — no origins will be allowed. Set at least one origin in .env")
    logger.info(f"CORS origins: {origins}")
    logger.info(f"Environment: {app_settings.DEPLOYMENT_ENV}")

    # Connect to DB — retry up to 5x to handle Neon cold starts
    for attempt in range(1, 6):
        try:
            await engine.dispose()
            async with engine.begin() as conn:
                await conn.execute(text("DEALLOCATE ALL"))
                await conn.run_sync(Base.metadata.create_all)
                # Safe column additions (idempotent — ignored if column already exists)
                for stmt in [
                    "ALTER TABLE plans ADD COLUMN IF NOT EXISTS free_trial_days INTEGER NOT NULL DEFAULT 7",
                    "ALTER TABLE plans ADD COLUMN IF NOT EXISTS free_features TEXT NOT NULL DEFAULT ''",
                    # Remove duplicates (keep best RTF per device) before adding unique constraint
                    """DELETE FROM benchmark_results WHERE id NOT IN (
                        SELECT DISTINCT ON (hardware_id) id FROM benchmark_results
                        ORDER BY hardware_id, whisper_small_rtf ASC NULLS LAST
                    )""",
                    # One row per device enforced at DB level — idempotent
                    "CREATE UNIQUE INDEX IF NOT EXISTS uq_benchmark_hardware_id ON benchmark_results (hardware_id)",
                    # ── Collapse store-only benchmark columns into a single JSONB `results` blob ──
                    # (cpu/gpu/ram/device/other RTFs are never filtered — only whisper_small_rtf stays a column)
                    "ALTER TABLE benchmark_results ADD COLUMN IF NOT EXISTS results JSONB",
                    # Backfill + drop wrapped in a DO block with dynamic SQL so the column references
                    # are only evaluated WHEN the old columns still exist (idempotent across restarts).
                    """DO $$
                    BEGIN
                        IF EXISTS (
                            SELECT 1 FROM information_schema.columns
                            WHERE table_name='benchmark_results' AND column_name='cpu_model'
                        ) THEN
                            EXECUTE $sql$
                                UPDATE benchmark_results SET results = jsonb_build_object(
                                    'cpu_model', COALESCE(cpu_model, ''),
                                    'gpu_name', COALESCE(gpu_name, ''),
                                    'gpu_vram_mb', COALESCE(gpu_vram_mb, 0),
                                    'ram_mb', COALESCE(ram_mb, 0),
                                    'device_manufacturer', COALESCE(device_manufacturer, ''),
                                    'device_model', COALESCE(device_model, ''),
                                    'whisper_medium_rtf', whisper_medium_rtf,
                                    'llm_tokens_per_sec', llm_tokens_per_sec,
                                    'translate_sentences_per_sec', translate_sentences_per_sec
                                ) WHERE results IS NULL
                            $sql$;
                            ALTER TABLE benchmark_results
                                DROP COLUMN IF EXISTS cpu_model,
                                DROP COLUMN IF EXISTS gpu_name,
                                DROP COLUMN IF EXISTS gpu_vram_mb,
                                DROP COLUMN IF EXISTS ram_mb,
                                DROP COLUMN IF EXISTS device_manufacturer,
                                DROP COLUMN IF EXISTS device_model,
                                DROP COLUMN IF EXISTS whisper_medium_rtf,
                                DROP COLUMN IF EXISTS llm_tokens_per_sec,
                                DROP COLUMN IF EXISTS translate_sentences_per_sec;
                        END IF;
                    END $$;""",
                ]:
                    await conn.execute(text(stmt))
                # Backfill features on existing plans if blank
                _yearly_features = "AI Transcription (100+ languages)|AI Translation (21 languages)|Orin AI Search & Chat|Video Summarization|GPU-accelerated processing|Performance benchmark|Priority support"
                _free_features = "Import any video format|Playlist management|Full video playback|Subtitle display & styling"
                await conn.execute(text(
                    "UPDATE plans SET features = :f WHERE id = 'premium_yearly' AND (features IS NULL OR features = '')"
                ), {"f": _yearly_features})
                await conn.execute(text(
                    "UPDATE plans SET features = :f WHERE id = 'premium_monthly' AND (features IS NULL OR features = '')"
                ), {"f": _yearly_features})
                await conn.execute(text(
                    "UPDATE plans SET free_features = :f WHERE (free_features IS NULL OR free_features = '')"
                ), {"f": _free_features})
            logger.info("Database connected and tables verified.")
            break
        except Exception as e:
            if attempt < 5:
                logger.warning(f"DB connect attempt {attempt}/5 failed ({type(e).__name__}), retrying in {attempt * 2}s...")
                await asyncio.sleep(attempt * 2)
            else:
                logger.critical(
                    f"FATAL: Cannot connect to database after 5 attempts.\n"
                    f"  Error: {type(e).__name__}: {e}\n"
                    f"  Check DATABASE_URL in .env.\n"
                    f"  Current URL (masked): {str(app_settings.DATABASE_URL)[:40]}..."
                )
                raise

    # Seed default settings if not present
    from .database import async_session
    async with async_session() as db:
        for key, val in [
            ("FREE_TRIAL_MONTHS", str(app_settings.DEFAULT_FREE_TRIAL_MONTHS)),
            ("FREE_TRIAL_MODE", "months"),          # "months" or "until_date"
            ("FREE_TRIAL_UNTIL_DATE", ""),           # ISO date like "2026-09-30" (only used when mode=until_date)
            ("MAX_DEVICES_PER_USER", str(app_settings.DEFAULT_MAX_DEVICES)),
            ("LICENSE_PREMIUM_DAYS", str(app_settings.DEFAULT_PREMIUM_DAYS)),
            ("PAYMENT_MODE", "free"),               # "free" = beta/everyone premium, "paid" = payments required
            ("FREE_TRIAL_ENABLED", "true"),         # "true" = trial offered when PAYMENT_MODE=paid, "false" = direct paid only
        ]:
            existing = await db.get(Setting, key)
            if existing is None:
                db.add(Setting(key=key, value=val))
        # Seed default plans if not present
        default_plans = [
            {"id": "premium_yearly", "name": "Premium - Yearly", "amount": 99900, "currency": "INR",
             "description": "Orieon Premium - 1 Year", "duration_days": 365, "tier": "premium", "is_popular": True},
            {"id": "premium_monthly", "name": "Premium - Monthly", "amount": 14900, "currency": "INR",
             "description": "Orieon Premium - 1 Month", "duration_days": 30, "tier": "premium", "is_popular": False},
        ]
        for p in default_plans:
            existing = await db.get(Plan, p["id"])
            if existing is None:
                db.add(Plan(**p))

        # Seed default admin user if none exists
        from sqlalchemy import select, func
        admin_count = (await db.execute(select(func.count()).select_from(AdminUser))).scalar()
        if admin_count == 0:
            from .auth_utils import hash_password
            db.add(AdminUser(
                username=app_settings.ADMIN_DEFAULT_USERNAME,
                password_hash=hash_password(app_settings.ADMIN_DEFAULT_PASSWORD),
            ))

        # Seed default site content if empty
        from .models import SiteContent
        # Clean up old pricing plan content (now managed by Plans page)
        from sqlalchemy import delete as sa_delete
        await db.execute(
            sa_delete(SiteContent).where(
                SiteContent.key.like("pricing.free.%") | SiteContent.key.like("pricing.pro.%")
            )
        )

        content_count = (await db.execute(select(func.count()).select_from(SiteContent))).scalar()
        if content_count == 0:
            defaults = [
                ("hero.badge", "V3.0 Intelligence", "hero"),
                ("hero.subtitle", "The world's first AI-native video player that indexes every word, visual, and moment. Search your local library like a private neural network.", "hero"),
                ("pricing.title", "Two plans. Both free.", "pricing"),
                ("pricing.subtitle", "Every feature is completely free right now. No credit card, no time limit, no catch.", "pricing"),
                ("pricing.footer", "Paid plans will be introduced later. You'll be notified in advance.", "pricing"),
                ("demo.title", "Subtitles, Instantly.", "demo"),
                ("demo.subtitle", "Transcribe, translate, and search any video - completely offline. Powered by local AI, no cloud required.", "demo"),
                ("download.note", "Free during beta | Account required | Works offline after setup", "download"),
            ]
            for key, value, section in defaults:
                db.add(SiteContent(key=key, value=value, section=section))

        await db.commit()

    yield
