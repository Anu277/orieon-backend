"""Align devices table fingerprint columns with the real hwid fields the
C++ engine actually returns (bios_serial, cpu_model, machine_guid,
system_uuid, baseboard_serial) instead of the aspirational schema from
0004 that never matched (system_uuid, bios_serial, motherboard_serial,
cpu_id) and left the whole fingerprinting flow silently broken.

Revision ID: 0006
Revises: 0005
Create Date: 2026-07-10
"""
from alembic import op
import sqlalchemy as sa

revision = '0006'
down_revision = '0005'
branch_labels = None
depends_on = None


def upgrade() -> None:
    # motherboard_serial -> baseboard_serial (same real-world concept, correct name)
    op.alter_column('devices', 'motherboard_serial', new_column_name='baseboard_serial')

    # os_machine_guid -> machine_guid (both read the same real registry value;
    # one column now serves both the fingerprint flow and system-info flow)
    op.alter_column('devices', 'os_machine_guid', new_column_name='machine_guid')

    # cpu_id is dropped — the fingerprint flow now uses the existing cpu_model
    # column (CPU brand string) instead of a separate, never-matching cpu_id field
    op.drop_column('devices', 'cpu_id')


def downgrade() -> None:
    op.add_column('devices', sa.Column('cpu_id', sa.String(100), server_default=''))
    op.alter_column('devices', 'machine_guid', new_column_name='os_machine_guid')
    op.alter_column('devices', 'baseboard_serial', new_column_name='motherboard_serial')
