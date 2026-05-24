"""add free_trial_used and has_ever_paid flags to users

Revision ID: user_subscription_flags
Revises: geo_payments_stripe
Create Date: 2026-04-19 00:00:00

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = 'user_subscription_flags'
down_revision: Union[str, None] = 'geo_payments_stripe'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('users', sa.Column('free_trial_used', sa.Boolean(), server_default='false', nullable=False))
    op.add_column('users', sa.Column('has_ever_paid', sa.Boolean(), server_default='false', nullable=False))

    # Backfill: mark existing users who have a free_trial license
    op.execute("""
        UPDATE users SET free_trial_used = true
        WHERE id IN (
            SELECT DISTINCT user_id FROM licenses WHERE tier = 'free_trial'
        )
    """)

    # Backfill: mark existing users who have ever had a payment captured
    op.execute("""
        UPDATE users SET has_ever_paid = true
        WHERE id IN (
            SELECT DISTINCT user_id FROM payments WHERE status = 'captured' AND user_id IS NOT NULL
        )
    """)


def downgrade() -> None:
    op.drop_column('users', 'has_ever_paid')
    op.drop_column('users', 'free_trial_used')
