from __future__ import annotations

from typing import Any

from fastapi import Request
from fastapi.responses import RedirectResponse

from app.core.config import get_settings
from app.core.security import (
    decode_access_token,
    decode_backup_codes_token,
    decode_mfa_pending_token,
)


def _cookie_secure() -> bool:
    return get_settings().cookie_secure


def set_auth_cookie(response, token: str) -> None:
    response.set_cookie(
        "access_token",
        token,
        httponly=True,
        samesite="lax",
        path="/",
        secure=_cookie_secure(),
    )


def clear_auth_cookie(response) -> None:
    response.delete_cookie("access_token", path="/")


def set_mfa_pending_cookie(response, token: str) -> None:
    response.set_cookie(
        "mfa_pending",
        token,
        httponly=True,
        samesite="lax",
        path="/",
        secure=_cookie_secure(),
    )


def clear_mfa_pending_cookie(response) -> None:
    response.delete_cookie("mfa_pending", path="/")


def set_backup_codes_cookie(response, token: str) -> None:
    response.set_cookie(
        "backup_codes_token",
        token,
        httponly=True,
        samesite="lax",
        path="/web/mfa/backup-codes",
        secure=_cookie_secure(),
    )


def clear_backup_codes_cookie(response) -> None:
    response.delete_cookie("backup_codes_token", path="/web/mfa/backup-codes")


def get_backup_codes_payload(request: Request) -> dict[str, Any] | None:
    token = request.cookies.get("backup_codes_token")
    if not token:
        return None
    try:
        return decode_backup_codes_token(token)
    except Exception:
        return None


def get_mfa_pending_user_id(request: Request) -> int | None:
    token = request.cookies.get("mfa_pending")
    if not token:
        return None
    try:
        payload = decode_mfa_pending_token(token)
        return int(payload["sub"])
    except Exception:
        return None


def get_user_id_from_request(request: Request) -> int | None:
    token = request.cookies.get("access_token")
    if not token:
        return None
    try:
        payload = decode_access_token(token)
        return int(payload["sub"])
    except Exception:
        return None


def require_user_id(request: Request):
    user_id = get_user_id_from_request(request)
    if user_id is None:
        return RedirectResponse(url="/web/login", status_code=303)
    return user_id
