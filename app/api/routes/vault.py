from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.db.session import get_db
from app.schemas.vault import (
    VaultItemCreate,
    VaultItemMeta,
    VaultItemPatch,
    VaultItemRead,
    VaultItemUpdatePlaintext,
)
from app.services import vault_service

router = APIRouter()


def _item_to_meta(item) -> VaultItemMeta:
    return VaultItemMeta(
        id=item.id,
        name=item.name,
        kind=item.kind,
        is_favorite=item.is_favorite,
        website_url=item.website_url,
        login_username=item.login_username,
        created_at=item.created_at,
        updated_at=item.updated_at,
    )


def _item_to_read(item, plaintext: str) -> VaultItemRead:
    return VaultItemRead(
        id=item.id,
        name=item.name,
        kind=item.kind,
        is_favorite=item.is_favorite,
        website_url=item.website_url,
        login_username=item.login_username,
        plaintext=plaintext,
        created_at=item.created_at,
        updated_at=item.updated_at,
    )


@router.post("/items", response_model=VaultItemMeta, status_code=status.HTTP_201_CREATED)
def create_vault_item(
    payload: VaultItemCreate,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
) -> VaultItemMeta:
    try:
        item = vault_service.create_item(
            db=db,
            user_id=current_user.id,
            name=payload.name,
            kind=payload.kind,
            plaintext=payload.plaintext,
            website_url=payload.website_url,
            login_username=payload.login_username,
        )
    except vault_service.VaultItemConflictError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Vault item name already exists"
        )
    return _item_to_meta(item)


@router.get("/items", response_model=list[VaultItemMeta])
def list_vault_items(
    kind: str | None = None,
    q: str | None = None,
    favorite: bool | None = None,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
) -> list[VaultItemMeta]:
    items = vault_service.list_items(
        db=db, user_id=current_user.id, kind=kind, q=q, favorite=favorite,
    )
    return [_item_to_meta(item) for item in items]


@router.get("/items/{item_id}", response_model=VaultItemRead)
def get_vault_item(
    item_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
) -> VaultItemRead:
    item = vault_service.get_item(db=db, user_id=current_user.id, item_id=item_id)
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vault item not found")
    try:
        plaintext = vault_service.decrypt_item(item, user_id=current_user.id)
    except vault_service.VaultItemNotFoundError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vault item not found")
    return _item_to_read(item, plaintext)


@router.put("/items/{item_id}", response_model=VaultItemRead)
def update_vault_item_plaintext(
    item_id: int,
    payload: VaultItemUpdatePlaintext,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
) -> VaultItemRead:
    item = vault_service.update_plaintext(
        db=db, user_id=current_user.id, item_id=item_id, plaintext=payload.plaintext
    )
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vault item not found")
    return _item_to_read(item, payload.plaintext)


@router.patch("/items/{item_id}", response_model=VaultItemMeta)
def patch_vault_item(
    item_id: int,
    payload: VaultItemPatch,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
) -> VaultItemMeta:
    kwargs: dict = {}
    if payload.name is not None:
        kwargs["name"] = payload.name
    if payload.kind is not None:
        kwargs["kind"] = payload.kind
    if payload.is_favorite is not None:
        kwargs["is_favorite"] = payload.is_favorite
    if payload.website_url is not None:
        kwargs["website_url"] = payload.website_url
    if payload.login_username is not None:
        kwargs["login_username"] = payload.login_username
    try:
        item = vault_service.patch_item(
            db=db, user_id=current_user.id, item_id=item_id, **kwargs,
        )
    except vault_service.VaultItemConflictError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Vault item name already exists"
        )
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vault item not found")
    return _item_to_meta(item)


@router.post("/items/{item_id}/favorite", response_model=VaultItemMeta)
def toggle_favorite(
    item_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
) -> VaultItemMeta:
    item = vault_service.toggle_favorite(db=db, user_id=current_user.id, item_id=item_id)
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vault item not found")
    return _item_to_meta(item)


@router.delete("/items/{item_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_vault_item(
    item_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
) -> Response:
    deleted = vault_service.delete_item(db=db, user_id=current_user.id, item_id=item_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vault item not found")
    return Response(status_code=status.HTTP_204_NO_CONTENT)
