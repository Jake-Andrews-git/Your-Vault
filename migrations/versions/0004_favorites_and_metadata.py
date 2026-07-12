"""add favorites and credential metadata columns

Revision ID: 0004_favorites_and_metadata
Revises: 0003_mfa_and_hardening
Create Date: 2026-03-24 00:00:00.000000

"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0004_favorites_and_metadata"
down_revision = "0003_mfa_and_hardening"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("vault_items", sa.Column("is_favorite", sa.Boolean(), server_default="0", nullable=False))
    op.add_column("vault_items", sa.Column("website_url", sa.String(2048), nullable=True))
    op.add_column("vault_items", sa.Column("login_username", sa.String(255), nullable=True))


def downgrade() -> None:
    op.drop_column("vault_items", "login_username")
    op.drop_column("vault_items", "website_url")
    op.drop_column("vault_items", "is_favorite")
