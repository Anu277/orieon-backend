import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import relationship

from .database import Base


def utcnow():
    return datetime.now(timezone.utc)


def new_uuid():
    return uuid.uuid4()


class User(Base):
    __tablename__ = "users"

    id = Column(UUID(as_uuid=True), primary_key=True, default=new_uuid)
    email = Column(String(255), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    name = Column(String(100), nullable=False)
    country = Column(String(2), default="")
    email_verified = Column(Boolean, default=False)
    is_blocked = Column(Boolean, default=False)
    verification_code = Column(String(10), nullable=True)
    verification_code_sent_at = Column(DateTime(timezone=True), nullable=True)
    reset_token = Column(String(128), nullable=True, index=True)
    reset_token_expires_at = Column(DateTime(timezone=True), nullable=True)
    first_login = Column(DateTime(timezone=True), nullable=True)
    last_login = Column(DateTime(timezone=True), nullable=True)
    signup_ip = Column(String(45), default="")
    last_login_ip = Column(String(45), default="")
    geo_country = Column(String(2), default="")   # auto-detected from IP
    geo_city = Column(String(100), default="")
    personality = Column(String(20), default="friendly")  # friendly, genz, hype, witty, chill
    device_removal_locked_until = Column(DateTime(timezone=True), nullable=True)  # set after admin removes a device
    free_trial_used = Column(Boolean, default=False)  # set True once free_trial license issued; never reset
    has_ever_paid = Column(Boolean, default=False)    # set True once any payment captured; never reset
    terms_accepted_at = Column(DateTime(timezone=True), nullable=True)  # consent timestamp (DPDPA)
    terms_version = Column(String(20), nullable=True)  # policy version string accepted, e.g. "2026-07"
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    devices = relationship("Device", back_populates="user", cascade="all, delete-orphan")
    licenses = relationship("License", back_populates="user", cascade="all, delete-orphan")


class Device(Base):
    __tablename__ = "devices"

    id = Column(UUID(as_uuid=True), primary_key=True, default=new_uuid)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    hardware_id = Column(String(64), nullable=False, index=True)
    device_name = Column(String(100), default="")

    # ── Hardware Fingerprinting (Smart Device Identification) ──
    # Core identifiers for device fingerprinting (stable, don't change on repairs)
    system_uuid = Column(String(100), default="")  # SMBIOS UUID (Win32_ComputerSystemProduct.UUID)
    bios_serial = Column(String(100), default="")  # BIOS/UEFI serial number
    baseboard_serial = Column(String(100), default="")  # Motherboard serial ("NONE" if OEM placeholder)
    machine_guid = Column(String(100), default="")  # Windows-install-persistent GUID (HKLM...MachineGuid)
    cpu_model = Column(String(200), default="")  # CPU brand string
    tpm_ek_hash = Column(String(256), nullable=True)  # TPM endorsement key hash (optional)

    # Fingerprint hash (SHA256 of stable identifiers)
    device_fingerprint = Column(String(64), default="")  # SHA256(bios|cpu|guid|uuid|baseboard)
    fingerprint_verified = Column(Boolean, default=False)  # Is fingerprint HMAC verified?
    fingerprint_verified_at = Column(DateTime(timezone=True), nullable=True)  # When verified

    # Component tracking (store all IDs for smart matching)
    fingerprint_components = Column(JSONB, nullable=True)  # JSON: {bios_serial, cpu_model, machine_guid, system_uuid, baseboard_serial}

    # ── Hardware ID Security ──
    # HMAC signature to prove device ownership
    hardware_id_signature = Column(String(128), default="")  # HMAC-SHA256 of hardware_id + timestamp
    hw_signature_timestamp = Column(DateTime(timezone=True), nullable=True)  # When signature was created
    hw_signature_verified = Column(Boolean, default=False)  # Is signature HMAC verified?

    # ── Device Information (System Specs) ──
    gpu_name = Column(String(200), default="")
    ram_mb = Column(Integer, default=0)

    # ── Tracking ──
    registered_at = Column(DateTime(timezone=True), default=utcnow)
    last_seen = Column(DateTime(timezone=True), default=utcnow)
    last_ip = Column(String(45), default="")
    is_blocked = Column(Boolean, default=False)
    benchmark_data = Column(JSONB, nullable=True)  # full benchmark JSON blob
    benchmark_updated_at = Column(DateTime(timezone=True), nullable=True)
    security_email_sent = Column(Boolean, default=False)  # True once new-device email has been sent

    user = relationship("User", back_populates="devices")

    __table_args__ = (
        UniqueConstraint("user_id", "hardware_id", name="uq_user_device"),
    )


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


class Telemetry(Base):
    __tablename__ = "telemetry"

    id = Column(UUID(as_uuid=True), primary_key=True, default=new_uuid)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    hardware_id = Column(String(64), default="")
    event_type = Column(String(50), nullable=False)
    payload = Column(JSONB, default=dict)
    client_date = Column(DateTime(timezone=True), nullable=True)
    server_date = Column(DateTime(timezone=True), default=utcnow)
    ip_address = Column(String(45), default="")


class BenchmarkResult(Base):
    __tablename__ = "benchmark_results"
    __table_args__ = (UniqueConstraint("hardware_id", name="uq_benchmark_hardware_id"),)

    id = Column(UUID(as_uuid=True), primary_key=True, default=new_uuid)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)   # admin lookup + FK
    hardware_id = Column(String(64), nullable=False, index=True)                  # unique upsert key
    whisper_small_rtf = Column(Float, nullable=True)                             # "is this run better?" comparison key
    # All other benchmark fields are store-only (never filtered/sorted) — kept as one JSON blob.
    # Shape: { cpu_model, gpu_name, gpu_vram_mb, ram_mb, device_manufacturer, device_model,
    #          whisper_medium_rtf, llm_tokens_per_sec, translate_sentences_per_sec }
    results = Column(JSONB, nullable=True)
    benchmark_date = Column(DateTime(timezone=True), default=utcnow)


class Notification(Base):
    __tablename__ = "notifications"

    id = Column(UUID(as_uuid=True), primary_key=True, default=new_uuid)
    title = Column(String(200), nullable=False)
    message = Column(Text, nullable=False)
    type = Column(String(20), default="info")
    target = Column(String(20), default="all")
    target_user_id = Column(UUID(as_uuid=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    send_after = Column(DateTime(timezone=True), nullable=True)  # Delay delivery — not visible to users until this time


class NotificationRead(Base):
    __tablename__ = "notification_reads"

    id = Column(UUID(as_uuid=True), primary_key=True, default=new_uuid)
    notification_id = Column(UUID(as_uuid=True), ForeignKey("notifications.id", ondelete="CASCADE"), nullable=False)
    device_id = Column(String(64), nullable=False, index=True)
    read_at = Column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (
        UniqueConstraint("notification_id", "device_id", name="uq_notif_device_read"),
    )


class NotificationWebRead(Base):
    __tablename__ = "notification_web_reads"

    id = Column(UUID(as_uuid=True), primary_key=True, default=new_uuid)
    notification_id = Column(UUID(as_uuid=True), ForeignKey("notifications.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    read_at = Column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (
        UniqueConstraint("notification_id", "user_id", name="uq_notif_user_web_read"),
    )


class IssueReport(Base):
    __tablename__ = "issue_reports"

    id = Column(UUID(as_uuid=True), primary_key=True, default=new_uuid)
    ticket_id = Column(String(20), nullable=True, unique=True, index=True)  # e.g. ORI-20260405-A3F2
    device_id = Column(String(64), nullable=False, index=True)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True, index=True)
    user_email = Column(String(255), default="")
    category = Column(String(100), nullable=False)
    description = Column(Text, nullable=False)
    context = Column(String(100), default="")
    logs = Column(Text, default="")
    client_timestamp = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    ip_address = Column(String(45), default="")
    image_url = Column(String(500), nullable=True)  # R2 public URL for attached screenshot
    resolved = Column(Boolean, default=False)
    admin_notes = Column(Text, default="")


class Review(Base):
    __tablename__ = "reviews"

    id = Column(UUID(as_uuid=True), primary_key=True, default=new_uuid)
    device_id = Column(String(64), unique=True, nullable=False, index=True)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    name = Column(String(100), default="")
    email = Column(String(255), default="")
    rating = Column(Integer, nullable=False)
    review = Column(Text, nullable=False)
    feedback = Column(Text, default="")
    client_timestamp = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    ip_address = Column(String(45), default="")


class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id = Column(UUID(as_uuid=True), primary_key=True, default=new_uuid)
    alert_type = Column(String(50), nullable=False, index=True)  # tampered_signature, expired_replay, rate_limit, brute_force, path_traversal, webhook_forge
    severity = Column(String(10), nullable=False, default="medium")  # low, medium, high, critical
    source_ip = Column(String(45), default="")
    device_id = Column(String(64), default="")
    endpoint = Column(String(200), default="")
    details = Column(Text, default="")
    request_body = Column(Text, default="")
    created_at = Column(DateTime(timezone=True), default=utcnow)
    resolved = Column(Boolean, default=False)


class CheckoutToken(Base):
    __tablename__ = "checkout_tokens"

    id = Column(UUID(as_uuid=True), primary_key=True, default=new_uuid)
    token = Column(String(128), unique=True, nullable=False, index=True)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    device_id = Column(String(64), default="")
    used = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    expires_at = Column(DateTime(timezone=True), nullable=False)


class SiteVisit(Base):
    __tablename__ = "site_visits"

    id = Column(UUID(as_uuid=True), primary_key=True, default=new_uuid)
    ip_hash = Column(String(64), nullable=False, unique=True, index=True)  # SHA-256 of IP — 1 row per unique visitor
    visit_count = Column(Integer, default=1)   # total times this IP has visited
    country = Column(String(2), default="")
    first_seen = Column(DateTime(timezone=True), default=utcnow)
    last_seen = Column(DateTime(timezone=True), default=utcnow)


class WaitlistEntry(Base):
    __tablename__ = "waitlist"

    id = Column(UUID(as_uuid=True), primary_key=True, default=new_uuid)
    email = Column(String(255), nullable=False, index=True)
    platform = Column(String(20), nullable=False)   # "macos" | "linux"
    created_at = Column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (UniqueConstraint("email", "platform", name="uq_waitlist_email_platform"),)


class AdminUser(Base):
    __tablename__ = "admin_users"

    id = Column(UUID(as_uuid=True), primary_key=True, default=new_uuid)
    username = Column(String(50), unique=True, nullable=False, index=True)
    password_hash = Column(String(200), nullable=False)
    totp_secret = Column(String(64), nullable=True)
    totp_enabled = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    last_login = Column(DateTime(timezone=True), nullable=True)
    is_active = Column(Boolean, default=True)


class AdminSession(Base):
    __tablename__ = "admin_sessions"

    id = Column(UUID(as_uuid=True), primary_key=True, default=new_uuid)
    admin_user_id = Column(UUID(as_uuid=True), ForeignKey("admin_users.id", ondelete="CASCADE"), nullable=True)
    token = Column(String(128), unique=True, nullable=False, index=True)
    ip_address = Column(String(45), default="")
    created_at = Column(DateTime(timezone=True), default=utcnow)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    last_activity = Column(DateTime(timezone=True), default=utcnow)


class AdminAuditLog(Base):
    __tablename__ = "admin_audit_logs"

    id = Column(UUID(as_uuid=True), primary_key=True, default=new_uuid)
    session_id = Column(UUID(as_uuid=True), nullable=True)
    action = Column(String(100), nullable=False)
    endpoint = Column(String(200), default="")
    details = Column(Text, default="")
    ip_address = Column(String(45), default="")
    created_at = Column(DateTime(timezone=True), default=utcnow)
    is_deleted = Column(Boolean, default=False)  # Soft-delete — never hard-delete audit logs


class Setting(Base):
    __tablename__ = "settings"

    key = Column(String(50), primary_key=True)
    value = Column(String(255), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class SiteContent(Base):
    __tablename__ = "site_content"

    key = Column(String(100), primary_key=True)       # e.g. "pricing.title", "hero.headline"
    value = Column(Text, nullable=False, default="")   # the actual text content
    section = Column(String(50), default="")            # grouping: "hero", "pricing", "features", etc.
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class DeviceRemovalRequest(Base):
    __tablename__ = "device_removal_requests"

    id = Column(UUID(as_uuid=True), primary_key=True, default=new_uuid)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    device_name = Column(String(100), default="")
    hardware_id = Column(String(64), default="")
    reason = Column(Text, nullable=False)
    status = Column(String(20), default="pending")   # pending, approved, rejected
    admin_note = Column(Text, default="")
    created_at = Column(DateTime(timezone=True), default=utcnow)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
