"""add_user_avatar_url

Revision ID: 6b03c551f3f5
Revises: 7734c4b97b69
Create Date: 2026-07-16 01:23:14.058481+00:00

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = '6b03c551f3f5'
down_revision: Union[str, None] = '7734c4b97b69'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Only users.avatar_url is intentional here. Autogenerate also detected
    # the same unrelated pre-existing schema drift as 7734c4b97b69 — left
    # untouched, out of scope for this migration.
    op.add_column('users', sa.Column('avatar_url', sa.String(length=500), nullable=True))


def downgrade() -> None:
    op.drop_column('users', 'avatar_url')
