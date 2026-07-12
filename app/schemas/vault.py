from datetime import datetime
from urllib.parse import urlparse

from pydantic import BaseModel, field_validator


def _validate_website_url(v: str | None) -> str | None:
    if v is None:
        return None
    v = v.strip()
    if not v:
        return None
    parsed = urlparse(v)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("URL must start with http:// or https:// and include a valid domain")
    return v


def _normalise_username(v: str | None) -> str | None:
    if v is None:
        return None
    v = v.strip()
    return v if v else None


class VaultItemCreate(BaseModel):
    name: str
    kind: str
    plaintext: str
    website_url: str | None = None
    login_username: str | None = None

    @field_validator("website_url", mode="before")
    @classmethod
    def check_website_url(cls, v: str | None) -> str | None:
        return _validate_website_url(v)

    @field_validator("login_username", mode="before")
    @classmethod
    def check_login_username(cls, v: str | None) -> str | None:
        return _normalise_username(v)


class VaultItemMeta(BaseModel):
    id: int
    name: str
    kind: str
    is_favorite: bool
    website_url: str | None
    login_username: str | None
    created_at: datetime
    updated_at: datetime


class VaultItemRead(BaseModel):
    id: int
    name: str
    kind: str
    is_favorite: bool
    website_url: str | None
    login_username: str | None
    plaintext: str
    created_at: datetime
    updated_at: datetime


class VaultItemUpdatePlaintext(BaseModel):
    plaintext: str


class VaultItemPatch(BaseModel):
    name: str | None = None
    kind: str | None = None
    is_favorite: bool | None = None
    website_url: str | None = None
    login_username: str | None = None

    @field_validator("website_url", mode="before")
    @classmethod
    def check_website_url(cls, v: str | None) -> str | None:
        return _validate_website_url(v)

    @field_validator("login_username", mode="before")
    @classmethod
    def check_login_username(cls, v: str | None) -> str | None:
        return _normalise_username(v)
