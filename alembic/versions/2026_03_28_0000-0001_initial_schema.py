"""Initial schema — baseline of all existing tables.

Revision ID: 0001
Revises:
Create Date: 2026-03-28 00:00:00.000000+00:00

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "0001"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # --- users ---
    op.create_table(
        "users",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("email", sa.String(255), unique=True, nullable=False, index=True),
        sa.Column("password_hash", sa.String(255), nullable=False),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("country", sa.String(2), server_default=""),
        sa.Column("email_verified", sa.Boolean(), server_default=sa.text("false")),
        sa.Column("is_blocked", sa.Boolean(), server_default=sa.text("false")),
        sa.Column("verification_code", sa.String(10), nullable=True),
        sa.Column("verification_code_sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reset_token", sa.String(128), nullable=True, index=True),
        sa.Column("reset_token_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("first_login", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_login", sa.DateTime(timezone=True), nullable=True),
        sa.Column("signup_ip", sa.String(45), server_default=""),
        sa.Column("last_login_ip", sa.String(45), server_default=""),
        sa.Column("geo_country", sa.String(2), server_default=""),
        sa.Column("geo_city", sa.String(100), server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()")),
    )

    # --- devices ---
    op.create_table(
        "devices",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("hardware_id", sa.String(64), nullable=False, index=True),
        sa.Column("device_name", sa.String(100), server_default=""),
        sa.Column("bios_serial", sa.String(100), server_default=""),
        sa.Column("os_machine_guid", sa.String(100), server_default=""),
        sa.Column("cpu_model", sa.String(200), server_default=""),
        sa.Column("gpu_name", sa.String(200), server_default=""),
        sa.Column("ram_mb", sa.Integer(), server_default=sa.text("0")),
        sa.Column("registered_at", sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("last_seen", sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("last_ip", sa.String(45), server_default=""),
        sa.Column("is_blocked", sa.Boolean(), server_default=sa.text("false")),
        sa.UniqueConstraint("user_id", "hardware_id", name="uq_user_device"),
    )

    # --- activation_codes ---
    op.create_table(
        "activation_codes",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("code", sa.String(20), unique=True, nullable=False, index=True),
        sa.Column("tier", sa.String(20), nullable=False, server_default="premium"),
        sa.Column("duration_days", sa.Integer(), nullable=False, server_default=sa.text("365")),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("redeemed_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("redeemed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("source", sa.String(50), server_default="admin_manual"),
        sa.Column("payment_id", sa.String(255), server_default=""),
    )

    # --- licenses ---
    op.create_table(
        "licenses",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("license_key", sa.Text(), nullable=False),
        sa.Column("tier", sa.String(20), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("hardware_id", sa.String(64), nullable=False),
        sa.Column("is_revoked", sa.Boolean(), server_default=sa.text("false")),
        sa.Column("is_original", sa.Boolean(), server_default=sa.text("false")),
        sa.Column("activation_code_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("activation_codes.id"), nullable=True),
    )

    # --- plans ---
    op.create_table(
        "plans",
        sa.Column("id", sa.String(50), primary_key=True),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("amount", sa.Integer(), nullable=False),
        sa.Column("currency", sa.String(3), server_default="INR"),
        sa.Column("description", sa.String(255), server_default=""),
        sa.Column("duration_days", sa.Integer(), nullable=False),
        sa.Column("tier", sa.String(20), nullable=False, server_default="premium"),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true")),
        sa.Column("is_popular", sa.Boolean(), server_default=sa.text("false")),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()")),
    )

    # --- payments ---
    op.create_table(
        "payments",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True),
        sa.Column("user_email", sa.String(255), nullable=False, index=True),
        sa.Column("hardware_id", sa.String(64), server_default=""),
        sa.Column("razorpay_order_id", sa.String(255), nullable=False, index=True),
        sa.Column("razorpay_payment_id", sa.String(255), server_default="", index=True),
        sa.Column("plan", sa.String(50), nullable=False),
        sa.Column("amount", sa.Integer(), nullable=False),
        sa.Column("currency", sa.String(3), server_default="INR"),
        sa.Column("status", sa.String(20), server_default="created"),
        sa.Column("activation_code", sa.String(20), server_default=""),
        sa.Column("license_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("licenses.id"), nullable=True),
        sa.Column("ip_address", sa.String(45), server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("captured_at", sa.DateTime(timezone=True), nullable=True),
    )

    # --- telemetry ---
    op.create_table(
        "telemetry",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("hardware_id", sa.String(64), server_default=""),
        sa.Column("event_type", sa.String(50), nullable=False),
        sa.Column("payload", postgresql.JSONB(), server_default=sa.text("'{}'")),
        sa.Column("client_date", sa.DateTime(timezone=True), nullable=True),
        sa.Column("server_date", sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("ip_address", sa.String(45), server_default=""),
    )

    # --- benchmark_results ---
    op.create_table(
        "benchmark_results",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("hardware_id", sa.String(64), nullable=False, index=True),
        sa.Column("cpu_model", sa.String(200), server_default=""),
        sa.Column("gpu_name", sa.String(200), server_default=""),
        sa.Column("gpu_vram_mb", sa.Integer(), server_default=sa.text("0")),
        sa.Column("ram_mb", sa.Integer(), server_default=sa.text("0")),
        sa.Column("whisper_small_rtf", sa.Float(), nullable=True),
        sa.Column("whisper_medium_rtf", sa.Float(), nullable=True),
        sa.Column("llm_tokens_per_sec", sa.Float(), nullable=True),
        sa.Column("benchmark_date", sa.DateTime(timezone=True), server_default=sa.text("now()")),
    )

    # --- notifications ---
    op.create_table(
        "notifications",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("type", sa.String(20), server_default="info"),
        sa.Column("target", sa.String(20), server_default="all"),
        sa.Column("target_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
    )

    # --- notification_reads ---
    op.create_table(
        "notification_reads",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("notification_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("notifications.id", ondelete="CASCADE"), nullable=False),
        sa.Column("device_id", sa.String(64), nullable=False, index=True),
        sa.Column("read_at", sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.UniqueConstraint("notification_id", "device_id", name="uq_notif_device_read"),
    )

    # --- issue_reports ---
    op.create_table(
        "issue_reports",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("device_id", sa.String(64), nullable=False, index=True),
        sa.Column("category", sa.String(100), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("context", sa.String(100), server_default=""),
        sa.Column("logs", sa.Text(), server_default=""),
        sa.Column("client_timestamp", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("ip_address", sa.String(45), server_default=""),
        sa.Column("resolved", sa.Boolean(), server_default=sa.text("false")),
    )

    # --- reviews ---
    op.create_table(
        "reviews",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("device_id", sa.String(64), unique=True, nullable=False, index=True),
        sa.Column("email", sa.String(255), server_default=""),
        sa.Column("rating", sa.Integer(), nullable=False),
        sa.Column("review", sa.Text(), nullable=False),
        sa.Column("feedback", sa.Text(), server_default=""),
        sa.Column("client_timestamp", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("ip_address", sa.String(45), server_default=""),
    )

    # --- security_alerts ---
    op.create_table(
        "security_alerts",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("alert_type", sa.String(50), nullable=False, index=True),
        sa.Column("severity", sa.String(10), nullable=False, server_default="medium"),
        sa.Column("source_ip", sa.String(45), server_default=""),
        sa.Column("device_id", sa.String(64), server_default=""),
        sa.Column("endpoint", sa.String(200), server_default=""),
        sa.Column("details", sa.Text(), server_default=""),
        sa.Column("request_body", sa.Text(), server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("resolved", sa.Boolean(), server_default=sa.text("false")),
    )

    # --- checkout_tokens ---
    op.create_table(
        "checkout_tokens",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("token", sa.String(128), unique=True, nullable=False, index=True),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("device_id", sa.String(64), server_default=""),
        sa.Column("used", sa.Boolean(), server_default=sa.text("false")),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )

    # --- admin_users ---
    op.create_table(
        "admin_users",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("username", sa.String(50), unique=True, nullable=False, index=True),
        sa.Column("password_hash", sa.String(200), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("last_login", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true")),
    )

    # --- admin_sessions ---
    op.create_table(
        "admin_sessions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("admin_user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("admin_users.id", ondelete="CASCADE"), nullable=True),
        sa.Column("token", sa.String(128), unique=True, nullable=False, index=True),
        sa.Column("ip_address", sa.String(45), server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_activity", sa.DateTime(timezone=True), server_default=sa.text("now()")),
    )

    # --- admin_audit_logs ---
    op.create_table(
        "admin_audit_logs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("session_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("action", sa.String(100), nullable=False),
        sa.Column("endpoint", sa.String(200), server_default=""),
        sa.Column("details", sa.Text(), server_default=""),
        sa.Column("ip_address", sa.String(45), server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()")),
    )

    # --- settings ---
    op.create_table(
        "settings",
        sa.Column("key", sa.String(50), primary_key=True),
        sa.Column("value", sa.String(255), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()")),
    )


def downgrade() -> None:
    op.drop_table("settings")
    op.drop_table("admin_audit_logs")
    op.drop_table("admin_sessions")
    op.drop_table("admin_users")
    op.drop_table("checkout_tokens")
    op.drop_table("security_alerts")
    op.drop_table("reviews")
    op.drop_table("issue_reports")
    op.drop_table("notification_reads")
    op.drop_table("notifications")
    op.drop_table("benchmark_results")
    op.drop_table("telemetry")
    op.drop_table("payments")
    op.drop_table("plans")
    op.drop_table("licenses")
    op.drop_table("activation_codes")
    op.drop_table("devices")
    op.drop_table("users")
