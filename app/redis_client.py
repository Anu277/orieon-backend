"""Shared async Redis client (Upstash). Replaces the various in-process dict
caches/rate-limiters/queues that don't survive a Cloud Run restart or share
state across multiple instances.

get_redis() returns None if REDIS_URL isn't configured, so every call site
must fall back to "no cache" (not crash) when Redis is unavailable — this
keeps local dev working without a Redis instance.
"""

import logging

from redis.asyncio import Redis

from .config import settings

logger = logging.getLogger("orieon.redis")

_client: Redis | None = None
_warned_missing = False


def get_redis() -> Redis | None:
    global _client, _warned_missing
    if not settings.REDIS_URL:
        if not _warned_missing:
            logger.warning("[redis] REDIS_URL not set — caches/rate-limits/payment-stream running without Redis (single-instance only)")
            _warned_missing = True
        return None
    if _client is None:
        _client = Redis.from_url(settings.REDIS_URL, decode_responses=True)
    return _client
