"""add_missing_image_url_column

Migration 9311853c9cd6 ("add image_url to issue_reports") was committed with an
empty upgrade()/downgrade() -- an autogenerate that never actually captured the
column addition. Any DB whose history includes that revision is missing
issue_reports.image_url despite alembic reporting it as fully migrated. Uses
IF NOT EXISTS so this is safe to run against a DB that (by some other path)
already has the column.

Revision ID: 38bf79c066cf
Revises: 0006
Create Date: 2026-07-15 19:17:54.365137+00:00

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '38bf79c066cf'
down_revision: Union[str, None] = '0006'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("ALTER TABLE issue_reports ADD COLUMN IF NOT EXISTS image_url VARCHAR(500)")


def downgrade() -> None:
    op.execute("ALTER TABLE issue_reports DROP COLUMN IF EXISTS image_url")
