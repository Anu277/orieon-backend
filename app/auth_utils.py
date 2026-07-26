"""Password hashing, verification, and strength policy checks."""

import re

import bcrypt
from fastapi import HTTPException

from .config import settings as app_settings


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(plain: str, hashed: str) -> bool:
    return bcrypt.checkpw(plain.encode(), hashed.encode())


def enforce_password_policy(password: str) -> None:
    """Raises HTTPException(422) if password fails the configured strength policy."""
    if len(password) < app_settings.MIN_PASSWORD_LENGTH:
        raise HTTPException(422, f"Password must be at least {app_settings.MIN_PASSWORD_LENGTH} characters")
    if len(password) > app_settings.MAX_PASSWORD_LENGTH:
        raise HTTPException(422, f"Password must be at most {app_settings.MAX_PASSWORD_LENGTH} characters")
    if app_settings.REQUIRE_PASSWORD_UPPERCASE and not re.search(r'[A-Z]', password):
        raise HTTPException(422, "Password must contain at least one uppercase letter")
    if app_settings.REQUIRE_PASSWORD_LOWERCASE and not re.search(r'[a-z]', password):
        raise HTTPException(422, "Password must contain at least one lowercase letter")
    if app_settings.REQUIRE_PASSWORD_DIGIT and not re.search(r'[0-9]', password):
        raise HTTPException(422, "Password must contain at least one digit")
    if app_settings.REQUIRE_PASSWORD_SYMBOL and not re.search(r'[!@#$%^&*()_+\-=\[\]{}|;:\'",.<>?/\\`~]', password):
        raise HTTPException(422, "Password must contain at least one symbol (!@#$%^&*...)")
