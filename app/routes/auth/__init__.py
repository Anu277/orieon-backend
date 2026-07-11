"""Auth routes: signup, login, verify-email, forgot-password, devices, account."""

from fastapi import APIRouter

from . import account, devices, password_reset, signup_login, verification

router = APIRouter(prefix="/api/auth", tags=["auth"])

router.include_router(signup_login.router)
router.include_router(verification.router)
router.include_router(password_reset.router)
router.include_router(devices.router)
router.include_router(account.router)
