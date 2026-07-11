"""Payment routes: geo-aware plans, Razorpay (India) + Paddle (international)."""

from fastapi import APIRouter

from . import checkout, paddle, plans, razorpay, subscription
# Re-export for external call sites (e.g. auth/signup_login.py does
# `from ..payment import generate_activation_code`) — keeps that import path
# working unchanged now that payment.py is a package.
from .activation import generate_activation_code

router = APIRouter(prefix="/api/payment", tags=["payment"])

router.include_router(plans.router)
router.include_router(checkout.router)
router.include_router(razorpay.router)
router.include_router(paddle.router)
router.include_router(subscription.router)
