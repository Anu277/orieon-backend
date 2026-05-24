"""add user_id and name to reviews

Revision ID: 2026_04_19_0002
Revises: 2026_04_19_0001
Create Date: 2026-04-19
"""
from alembic import op
import sqlalchemy as sa

revision = '2026_04_19_0002'
down_revision = 'user_subscription_flags'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('reviews', sa.Column('user_id', sa.UUID(as_uuid=True), sa.ForeignKey('users.id', ondelete='SET NULL'), nullable=True))
    op.add_column('reviews', sa.Column('name', sa.String(100), nullable=True, server_default=''))
    op.create_index('ix_reviews_user_id', 'reviews', ['user_id'])

    # Backfill name from users table via device -> user join
    op.execute("""
        UPDATE reviews r
        SET user_id = d.user_id,
            name = u.name
        FROM devices d
        JOIN users u ON u.id = d.user_id
        WHERE d.hardware_id = r.device_id
    """)


def downgrade() -> None:
    op.drop_index('ix_reviews_user_id', table_name='reviews')
    op.drop_column('reviews', 'user_id')
    op.drop_column('reviews', 'name')
