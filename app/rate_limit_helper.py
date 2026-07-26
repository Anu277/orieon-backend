"""Shared rate-limit-then-429 helper used by route handlers."""

from fastapi import HTTPException

from .security import rate_store


async def require_rate_limit(key: str, max_requests: int, window_seconds: int, message: str) -> None:
    """Check rate_store; raise HTTPException(429, message.format(retry_after=...)) if exceeded.

    `message` may contain a `{retry_after}` placeholder, filled with the retry-after
    seconds. Message text is otherwise passed through unchanged, matching each
    call site's original wording.
    """
    allowed, retry_after = await rate_store.check(key, max_requests, window_seconds)
    if not allowed:
        raise HTTPException(429, message.format(retry_after=retry_after))
