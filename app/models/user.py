from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import relationship

from ..database import Base
from ._shared import new_uuid, utcnow


class User(Base):
    __tablename__ = "users"

    id = Column(UUID(as_uuid=True), primary_key=True, default=new_uuid)
    email = Column(String(255), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    name = Column(String(100), nullable=False)
    avatar_url = Column(String(500), nullable=True)  # must be one of app.avatars.ALL_AVATAR_URLS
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
