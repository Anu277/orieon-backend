from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship

from ..database import Base
from ._shared import new_uuid, utcnow


class ActivationCode(Base):
    __tablename__ = "activation_codes"

    id = Column(UUID(as_uuid=True), primary_key=True, default=new_uuid)
    code = Column(String(64), unique=True, nullable=False, index=True)
    tier = Column(String(20), nullable=False, default="premium")
    duration_days = Column(Float, nullable=False, default=365)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    owner_user_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True, index=True)  # buyer — only they can redeem
    redeemed_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    redeemed_at = Column(DateTime(timezone=True), nullable=True)
    source = Column(String(50), default="admin_manual")
    payment_id = Column(String(255), default="")


class License(Base):
    __tablename__ = "licenses"

    id = Column(UUID(as_uuid=True), primary_key=True, default=new_uuid)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    license_key = Column(Text, nullable=False)
    tier = Column(String(20), nullable=False)
    issued_at = Column(DateTime(timezone=True), default=utcnow)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    hardware_id = Column(String(64), nullable=False)
    is_revoked = Column(Boolean, default=False)
    is_original = Column(Boolean, default=False)
    activation_code_id = Column(UUID(as_uuid=True), ForeignKey("activation_codes.id"), nullable=True)

    user = relationship("User", back_populates="licenses")


class Plan(Base):
    __tablename__ = "plans"

    id = Column(String(50), primary_key=True)          # e.g. "premium_yearly"
    name = Column(String(100), nullable=False)          # "Premium - Yearly"
    amount = Column(Integer, nullable=False)             # in paise (99900 = ₹999)
    currency = Column(String(3), default="INR")
    description = Column(String(255), default="")
    features = Column(Text, default="")       # pipe-separated pro features
    free_features = Column(Text, default="")  # pipe-separated free plan features
    duration_days = Column(Float, nullable=False)
    free_trial_days = Column(Integer, nullable=False, default=7)
    tier = Column(String(20), nullable=False, default="premium")
    is_active = Column(Boolean, default=True)
    is_popular = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class Payment(Base):
    __tablename__ = "payments"

    id = Column(UUID(as_uuid=True), primary_key=True, default=new_uuid)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    user_email = Column(String(255), nullable=False, index=True)
    hardware_id = Column(String(64), default="")
    razorpay_order_id = Column(String(255), default="", index=True)
    razorpay_payment_id = Column(String(255), default="", index=True)
    paddle_transaction_id = Column(String(255), default="", index=True)
    paddle_customer_id = Column(String(255), default="")
    paddle_price_id = Column(String(255), default="")
    payment_provider = Column(String(20), default="razorpay")  # "razorpay" | "paddle"
    payment_method = Column(String(50), default="")            # "card" | "upi" | "netbanking" | "wallet"
    card_brand = Column(String(20), default="")                # "visa" | "mastercard" | "amex" etc.
    card_last4 = Column(String(4), default="")
    card_country = Column(String(2), default="")
    payment_method_detail = Column(String(255), default="")    # UPI VPA / bank name / wallet name — the
                                                                 # non-card specifics that used to only exist
                                                                 # transiently on the invoice email, never stored
    buyer_name = Column(String(100), default="")
    buyer_country = Column(String(2), default="")
    buyer_city = Column(String(100), default="")
    plan = Column(String(50), nullable=False)
    amount = Column(Integer, nullable=False)           # in smallest currency unit (paise for INR, cents for USD, etc.)
    currency = Column(String(3), default="INR")
    status = Column(String(20), default="created")     # created, captured, failed, refunded
    activation_code = Column(String(64), default="")
    license_id = Column(UUID(as_uuid=True), ForeignKey("licenses.id"), nullable=True)
    ip_address = Column(String(45), default="")
    invoice_number = Column(String(32), default="", index=True)  # e.g. INV-202604-A3F2C
    created_at = Column(DateTime(timezone=True), default=utcnow)
    captured_at = Column(DateTime(timezone=True), nullable=True)

    user = relationship("User")


class CheckoutToken(Base):
    __tablename__ = "checkout_tokens"

    id = Column(UUID(as_uuid=True), primary_key=True, default=new_uuid)
    token = Column(String(128), unique=True, nullable=False, index=True)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    device_id = Column(String(64), default="")
    used = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    expires_at = Column(DateTime(timezone=True), nullable=False)
