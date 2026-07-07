"""Add terms/privacy consent tracking to User table.

Revision ID: 0005
Revises: 0004
Create Date: 2026-07-07

Records when a user consented to the Terms of Service / Privacy Policy and
which policy version, so consent is demonstrable per-user (DPDPA requirement).
"""
from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision = '0005'
down_revision = '0004'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('users', sa.Column('terms_accepted_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('users', sa.Column('terms_version', sa.String(20), nullable=True))


def downgrade() -> None:
    op.drop_column('users', 'terms_version')
    op.drop_column('users', 'terms_accepted_at')
