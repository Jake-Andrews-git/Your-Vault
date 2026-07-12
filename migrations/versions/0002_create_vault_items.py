"""create vault items table

Revision ID: 0002_create_vault_items
Revises: 0001_create_users
Create Date: 2026-01-19 00:00:00.000000

"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0002_create_vault_items"
down_revision = "0001_create_users"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "vault_items",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("kind", sa.String(length=50), nullable=False),
        sa.Column("nonce_b64", sa.String(length=255), nullable=False),
        sa.Column("ciphertext_b64", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("user_id", "name", name="uq_vault_items_user_name"),
    )
    op.create_index("ix_vault_items_user_id", "vault_items", ["user_id"])


def downgrade() -> None:
    op.drop_index("ix_vault_items_user_id", table_name="vault_items")
    op.drop_table("vault_items")
