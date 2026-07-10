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

from ..database import Base
from ._shared import new_uuid, utcnow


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
