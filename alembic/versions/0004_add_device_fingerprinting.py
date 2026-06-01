"""Add device fingerprinting fields to Device table.

Revision ID: 0004
Revises: 0003
Create Date: 2026-06-28

This migration adds fields for smart device fingerprinting and HMAC signature verification.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision = '0004'
down_revision = '0003'
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Add device fingerprinting columns to devices table
    op.add_column('devices', sa.Column('system_uuid', sa.String(100), server_default=''))
    op.add_column('devices', sa.Column('motherboard_serial', sa.String(100), server_default=''))
    op.add_column('devices', sa.Column('cpu_id', sa.String(100), server_default=''))
    op.add_column('devices', sa.Column('tpm_ek_hash', sa.String(256), nullable=True))

    # Device fingerprint (SHA256 hash)
    op.add_column('devices', sa.Column('device_fingerprint', sa.String(64), server_default=''))
    op.add_column('devices', sa.Column('fingerprint_verified', sa.Boolean(), server_default=sa.false()))
    op.add_column('devices', sa.Column('fingerprint_verified_at', sa.DateTime(timezone=True), nullable=True))

    # Component tracking (JSON)
    op.add_column('devices', sa.Column('fingerprint_components', postgresql.JSONB(astext_type=sa.Text()), nullable=True))

    # Hardware ID signature (HMAC)
    op.add_column('devices', sa.Column('hardware_id_signature', sa.String(128), server_default=''))
    op.add_column('devices', sa.Column('hw_signature_timestamp', sa.DateTime(timezone=True), nullable=True))
    op.add_column('devices', sa.Column('hw_signature_verified', sa.Boolean(), server_default=sa.false()))

    # Create index for device_fingerprint lookup (used in login queries)
    op.create_index('idx_device_fingerprint', 'devices', ['device_fingerprint'])


def downgrade() -> None:
    # Remove index first
    op.drop_index('idx_device_fingerprint', table_name='devices')

    # Remove all added columns
    op.drop_column('devices', 'hw_signature_verified')
    op.drop_column('devices', 'hw_signature_timestamp')
    op.drop_column('devices', 'hardware_id_signature')
    op.drop_column('devices', 'fingerprint_components')
    op.drop_column('devices', 'fingerprint_verified_at')
    op.drop_column('devices', 'fingerprint_verified')
    op.drop_column('devices', 'device_fingerprint')
    op.drop_column('devices', 'tpm_ek_hash')
    op.drop_column('devices', 'cpu_id')
    op.drop_column('devices', 'motherboard_serial')
    op.drop_column('devices', 'system_uuid')
