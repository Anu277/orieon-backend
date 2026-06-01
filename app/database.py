import asyncio
import logging
import ssl as _ssl

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool
from sqlalchemy.orm import DeclarativeBase

from .config import settings

logger = logging.getLogger("orieon.database")

# Strip ?ssl=require from URL (handled via connect_args for asyncpg)
db_url = settings.DATABASE_URL.split("?")[0]

# asyncpg needs an SSL context for Supabase
ssl_context = _ssl.create_default_context()
# In production, enable full verification. For Neon managed TLS, CERT_REQUIRED is safe.
ssl_context.check_hostname = True
ssl_context.verify_mode = _ssl.CERT_REQUIRED

engine = create_async_engine(
    db_url,
    echo=False,
    connect_args={
        "ssl": ssl_context,
        "prepared_statement_cache_size": 0,
        "command_timeout": 30,
    },
    poolclass=NullPool,  # Cloud Run is serverless — Neon handles connection pooling
)
async_session = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


async def get_db():
    session: AsyncSession = async_session()
    try:
        yield session
    except GeneratorExit:
        raise
    except Exception:
        await session.rollback()
        raise
    finally:
        await session.close()
