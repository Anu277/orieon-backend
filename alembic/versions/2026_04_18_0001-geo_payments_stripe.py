"""geo payments and lemon squeezy columns

Revision ID: geo_payments_stripe
Revises: 37b2c2900569
Create Date: 2026-04-18 00:00:00

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = 'geo_payments_stripe'
down_revision: Union[str, None] = '37b2c2900569'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.alter_column('payments', 'razorpay_order_id', nullable=True, server_default='')
    op.add_column('payments', sa.Column('ls_order_id',       sa.String(255), server_default='', nullable=False))
    op.add_column('payments', sa.Column('ls_order_item_id',  sa.String(255), server_default='', nullable=False))
    op.add_column('payments', sa.Column('ls_customer_id',    sa.String(255), server_default='', nullable=False))
    op.add_column('payments', sa.Column('ls_variant_id',     sa.String(255), server_default='', nullable=False))
    op.add_column('payments', sa.Column('payment_provider',  sa.String(20),  server_default='razorpay', nullable=False))
    op.add_column('payments', sa.Column('payment_method',    sa.String(50),  server_default='', nullable=False))
    op.add_column('payments', sa.Column('card_brand',        sa.String(20),  server_default='', nullable=False))
    op.add_column('payments', sa.Column('card_last4',        sa.String(4),   server_default='', nullable=False))
    op.add_column('payments', sa.Column('card_country',      sa.String(2),   server_default='', nullable=False))
    op.add_column('payments', sa.Column('buyer_name',        sa.String(100), server_default='', nullable=False))
    op.add_column('payments', sa.Column('buyer_country',     sa.String(2),   server_default='', nullable=False))
    op.add_column('payments', sa.Column('buyer_city',        sa.String(100), server_default='', nullable=False))
    op.create_index('ix_payments_ls_order_id', 'payments', ['ls_order_id'])


def downgrade() -> None:
    op.drop_index('ix_payments_ls_order_id', table_name='payments')
    for col in ['buyer_city', 'buyer_country', 'buyer_name', 'card_country',
                'card_last4', 'card_brand', 'payment_method', 'payment_provider',
                'ls_variant_id', 'ls_customer_id', 'ls_order_item_id', 'ls_order_id']:
        op.drop_column('payments', col)
