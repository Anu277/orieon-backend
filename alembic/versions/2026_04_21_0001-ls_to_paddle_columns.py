"""Replace Lemon Squeezy columns with Paddle columns in payments table.

Revision ID: ls_to_paddle_0001
Revises: c5e361e61d2f
Create Date: 2026-04-21
"""
from alembic import op
import sqlalchemy as sa

revision: str = 'ls_to_paddle_0001'
down_revision: str = 'c5e361e61d2f'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('payments', sa.Column('paddle_transaction_id', sa.String(255), nullable=True, server_default=''))
    op.add_column('payments', sa.Column('paddle_customer_id', sa.String(255), nullable=True, server_default=''))
    op.add_column('payments', sa.Column('paddle_price_id', sa.String(255), nullable=True, server_default=''))
    op.create_index('ix_payments_paddle_transaction_id', 'payments', ['paddle_transaction_id'])

    op.drop_index('ix_payments_ls_order_id', table_name='payments')
    op.drop_column('payments', 'ls_order_id')
    op.drop_column('payments', 'ls_order_item_id')
    op.drop_column('payments', 'ls_customer_id')
    op.drop_column('payments', 'ls_variant_id')


def downgrade() -> None:
    op.drop_index('ix_payments_paddle_transaction_id', table_name='payments')
    op.drop_column('payments', 'paddle_transaction_id')
    op.drop_column('payments', 'paddle_customer_id')
    op.drop_column('payments', 'paddle_price_id')

    op.add_column('payments', sa.Column('ls_order_id', sa.String(255), nullable=True, server_default=''))
    op.add_column('payments', sa.Column('ls_order_item_id', sa.String(255), nullable=True, server_default=''))
    op.add_column('payments', sa.Column('ls_customer_id', sa.String(255), nullable=True, server_default=''))
    op.add_column('payments', sa.Column('ls_variant_id', sa.String(255), nullable=True, server_default=''))
    op.create_index('ix_payments_ls_order_id', 'payments', ['ls_order_id'])
