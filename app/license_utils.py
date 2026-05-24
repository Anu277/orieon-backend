"""License JWT signing and verification using RS256. Uses PyJWT+cryptography (no ecdsa dep)."""

import time
from datetime import datetime, timezone

import jwt
from jwt.exceptions import InvalidTokenError

from .config import settings


_private_key: str | None = None
_public_key: str | None = None


def _normalize_pem(raw: str) -> str:
    """Normalize \n literals in env var values to real newlines."""
    return raw.replace("\\n", "\n").strip()


def get_private_key() -> str:
    global _private_key
    if _private_key is None:
        if not settings.RSA_PRIVATE_KEY:
            raise RuntimeError("RSA_PRIVATE_KEY is not set in environment. Cannot sign licenses.")
        _private_key = _normalize_pem(settings.RSA_PRIVATE_KEY)
    return _private_key


def get_public_key() -> str:
    global _public_key
    if _public_key is None:
        if not settings.RSA_PUBLIC_KEY:
            raise RuntimeError("RSA_PUBLIC_KEY is not set in environment. Cannot verify licenses.")
        _public_key = _normalize_pem(settings.RSA_PUBLIC_KEY)
    return _public_key


def sign_license(user_id: str, hardware_id: str, tier: str, expires_at: datetime) -> str:
    """Create a signed JWT license key (RS256)."""
    payload = {
        "sub": user_id,
        "hwid": hardware_id,
        "tier": tier,
        "iat": int(time.time()),
        "exp": int(expires_at.timestamp()),
        "iss": "orieon-backend",
    }
    return jwt.encode(payload, get_private_key(), algorithm="RS256")


def verify_license(token: str) -> dict | None:
    """Verify and decode a license JWT. Returns claims dict or None."""
    try:
        return jwt.decode(
            token,
            get_public_key(),
            algorithms=["RS256"],
            options={"verify_aud": False},
        )
    except InvalidTokenError:
        return None


def create_session_token(user_id: str) -> str:
    """Create a session JWT (HS256, for API auth)."""
    payload = {
        "sub": user_id,
        "iat": int(time.time()),
        "exp": int(time.time()) + settings.SESSION_TOKEN_EXPIRE_HOURS * 3600,
        "type": "session",
    }
    return jwt.encode(payload, settings.SESSION_SECRET, algorithm="HS256")


def verify_session_token(token: str) -> dict | None:
    """Verify a session token. Returns claims or None."""
    try:
        return jwt.decode(token, settings.SESSION_SECRET, algorithms=["HS256"])
    except InvalidTokenError:
        return None
