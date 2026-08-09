"""add_payment_id_unique_constraints

Revision ID: b1c2d3e4f5a6
Revises: a9e89cbe7dab
Create Date: 2026-08-09 19:00:00.000000+00:00

Closes a race window introduced by moving the Paddle/Razorpay external API
calls in verify-transaction/verify_payment outside the row-level lock (see
paddle.py::_paddle_verify_transaction_impl and razorpay.py::_verify_payment_impl):
two near-simultaneous verify calls for the same payment could each pass the
"not yet processed" check before either commits, creating two ActivationCode/
Payment rows for one payment. Partial unique indexes (not plain unique
constraints) because these columns default to "" for rows that never had a
gateway payment (e.g. admin_manual activation codes, or a Payment row created
before checkout completes) — a blanket unique constraint would break on the
second such row.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = 'b1c2d3e4f5a6'
down_revision: Union[str, None] = 'a9e89cbe7dab'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute(
        "CREATE UNIQUE INDEX ix_activation_codes_payment_id_unique "
        "ON activation_codes (payment_id) WHERE payment_id != ''"
    )
    op.execute(
        "CREATE UNIQUE INDEX ix_payments_razorpay_payment_id_unique "
        "ON payments (razorpay_payment_id) WHERE razorpay_payment_id != ''"
    )
    op.execute(
        "CREATE UNIQUE INDEX ix_payments_paddle_transaction_id_unique "
        "ON payments (paddle_transaction_id) WHERE paddle_transaction_id != ''"
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_activation_codes_payment_id_unique")
    op.execute("DROP INDEX IF EXISTS ix_payments_razorpay_payment_id_unique")
    op.execute("DROP INDEX IF EXISTS ix_payments_paddle_transaction_id_unique")
