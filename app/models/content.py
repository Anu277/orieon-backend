from sqlalchemy import Column, DateTime, ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import UUID

from ..database import Base
from ._shared import new_uuid, utcnow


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


class NotificationWebDismissed(Base):
    """Per-user 'deleted from my feed' marker. A broadcast Notification row is
    shared across every recipient, so one user deleting it can't remove the row
    itself — this hides it from that user's feed only, same pattern as
    NotificationWebRead for read-state."""
    __tablename__ = "notification_web_dismissed"

    id = Column(UUID(as_uuid=True), primary_key=True, default=new_uuid)
    notification_id = Column(UUID(as_uuid=True), ForeignKey("notifications.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    dismissed_at = Column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (
        UniqueConstraint("notification_id", "user_id", name="uq_notif_user_web_dismissed"),
    )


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
