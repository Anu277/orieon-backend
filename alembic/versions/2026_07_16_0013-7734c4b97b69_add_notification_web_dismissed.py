"""add_notification_web_dismissed

Revision ID: 7734c4b97b69
Revises: 38bf79c066cf
Create Date: 2026-07-16 00:13:19.095640+00:00

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = '7734c4b97b69'
down_revision: Union[str, None] = '38bf79c066cf'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Only notification_web_dismissed is intentional here. Autogenerate also
    # detected unrelated pre-existing schema drift (benchmark_results index,
    # devices column types, plans.free_features nullability) — left untouched,
    # out of scope for this migration.
    op.create_table('notification_web_dismissed',
    sa.Column('id', sa.UUID(), nullable=False),
    sa.Column('notification_id', sa.UUID(), nullable=False),
    sa.Column('user_id', sa.UUID(), nullable=False),
    sa.Column('dismissed_at', sa.DateTime(timezone=True), nullable=True),
    sa.ForeignKeyConstraint(['notification_id'], ['notifications.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('notification_id', 'user_id', name='uq_notif_user_web_dismissed')
    )


def downgrade() -> None:
    op.drop_table('notification_web_dismissed')
