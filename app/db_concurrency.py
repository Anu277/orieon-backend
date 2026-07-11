"""Caps how many DB-heavy requests run at once, so a traffic burst (e.g. 100
concurrent signups) queues in-process instead of all opening a Neon connection
simultaneously and hitting the plan's connection ceiling.

One shared semaphore, not one per endpoint — every route here ultimately
competes for the same pool of Neon connections, so the limit has to be global
to mean anything. Requests past the limit wait in-process (FIFO); if a slot
doesn't free up within the timeout, the request fails fast with a 503 instead
of hanging until Cloud Run's own request timeout kills it anyway.
"""

import asyncio
from contextlib import asynccontextmanager

from fastapi import HTTPException

from .config import settings

_db_write_slots = asyncio.Semaphore(settings.DB_WRITE_CONCURRENCY_LIMIT)


@asynccontextmanager
async def db_write_slot():
    try:
        await asyncio.wait_for(_db_write_slots.acquire(), timeout=settings.DB_WRITE_QUEUE_TIMEOUT_SECONDS)
    except asyncio.TimeoutError:
        raise HTTPException(503, "Server is busy. Please try again in a moment.")
    try:
        yield
    finally:
        _db_write_slots.release()
