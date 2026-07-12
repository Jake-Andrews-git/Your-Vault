from __future__ import annotations

import binascii

from cryptography.exceptions import InvalidTag
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.security import decrypt_aead, encrypt_aead
from app.models.vault_item import VaultItem


_UNSET = object()


class VaultItemConflictError(Exception):
    pass


class VaultItemNotFoundError(Exception):
    pass


def create_item(
    db: Session,
    user_id: int,
    name: str,
    kind: str,
    plaintext: str,
    website_url: str | None = None,
    login_username: str | None = None,
) -> VaultItem:
    associated_data = f"user:{user_id}".encode("utf-8")
    nonce_b64, ciphertext_b64 = encrypt_aead(plaintext.encode("utf-8"), associated_data)
    item = VaultItem(
        user_id=user_id,
        name=name,
        kind=kind,
        website_url=website_url or None,
        login_username=login_username or None,
        nonce_b64=nonce_b64,
        ciphertext_b64=ciphertext_b64,
    )
    db.add(item)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise VaultItemConflictError("Vault item already exists") from exc
    db.refresh(item)
    return item


def list_items(
    db: Session,
    user_id: int,
    kind: str | None = None,
    q: str | None = None,
    favorite: bool | None = None,
) -> list[VaultItem]:
    stmt = select(VaultItem).where(VaultItem.user_id == user_id)
    if kind:
        stmt = stmt.where(VaultItem.kind.ilike(f"%{kind}%"))
    if q:
        stmt = stmt.where(VaultItem.name.ilike(f"%{q}%"))
    if favorite:
        stmt = stmt.where(VaultItem.is_favorite == True)  # noqa: E712
    return list(
        db.scalars(
            stmt.order_by(VaultItem.is_favorite.desc(), VaultItem.updated_at.desc())
        )
    )


def get_item(db: Session, user_id: int, item_id: int) -> VaultItem | None:
    return db.scalar(
        select(VaultItem).where(VaultItem.user_id == user_id, VaultItem.id == item_id)
    )


def delete_item(db: Session, user_id: int, item_id: int) -> bool:
    item = get_item(db, user_id, item_id)
    if not item:
        return False
    db.delete(item)
    db.commit()
    return True


def update_plaintext(
    db: Session, user_id: int, item_id: int, plaintext: str
) -> VaultItem | None:
    item = get_item(db, user_id, item_id)
    if not item:
        return None
    associated_data = f"user:{user_id}".encode("utf-8")
    nonce_b64, ciphertext_b64 = encrypt_aead(plaintext.encode("utf-8"), associated_data)
    item.nonce_b64 = nonce_b64
    item.ciphertext_b64 = ciphertext_b64
    db.commit()
    db.refresh(item)
    return item


def patch_item(
    db: Session,
    user_id: int,
    item_id: int,
    name: str | None = None,
    kind: str | None = None,
    is_favorite: bool | None = None,
    website_url: str | None = _UNSET,
    login_username: str | None = _UNSET,
) -> VaultItem | None:
    item = get_item(db, user_id, item_id)
    if not item:
        return None
    if name is not None:
        item.name = name
    if kind is not None:
        item.kind = kind
    if is_favorite is not None:
        item.is_favorite = is_favorite
    if website_url is not _UNSET:
        item.website_url = website_url
    if login_username is not _UNSET:
        item.login_username = login_username
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise VaultItemConflictError("Vault item already exists") from exc
    db.refresh(item)
    return item


def toggle_favorite(db: Session, user_id: int, item_id: int) -> VaultItem | None:
    item = get_item(db, user_id, item_id)
    if not item:
        return None
    item.is_favorite = not item.is_favorite
    db.commit()
    db.refresh(item)
    return item


def decrypt_item(item: VaultItem, user_id: int) -> str:
    associated_data = f"user:{user_id}".encode("utf-8")
    try:
        plaintext = decrypt_aead(item.nonce_b64, item.ciphertext_b64, associated_data)
    except (InvalidTag, ValueError, binascii.Error) as exc:
        raise VaultItemNotFoundError("Vault item not found") from exc
    return plaintext.decode("utf-8")
