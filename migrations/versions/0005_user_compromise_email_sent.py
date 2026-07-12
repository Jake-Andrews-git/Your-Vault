"""add last_compromise_email_sent_at to users

Revision ID: 0005_user_compromise_email_sent
Revises: 0004_favorites_and_metadata
Create Date: 2026-04-17 00:00:00.000000

"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0005_user_compromise_email_sent"
down_revision = "0004_favorites_and_metadata"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "users",
        sa.Column("last_compromise_email_sent_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("users", "last_compromise_email_sent_at")
