from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, String, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class VaultItem(Base):
    __tablename__ = "vault_items"
    __table_args__ = (UniqueConstraint("user_id", "name", name="uq_vault_items_user_name"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    kind: Mapped[str] = mapped_column(String(50), nullable=False)
    is_favorite: Mapped[bool] = mapped_column(Boolean, server_default="0", nullable=False)
    website_url: Mapped[Optional[str]] = mapped_column(String(2048), nullable=True)
    login_username: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    nonce_b64: Mapped[str] = mapped_column(String(255), nullable=False)
    ciphertext_b64: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )
