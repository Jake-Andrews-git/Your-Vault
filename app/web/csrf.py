from __future__ import annotations

import secrets

from fastapi import Request

from app.core.config import get_settings


def _set_csrf_cookie(response, token: str) -> None:
    response.set_cookie(
        "csrf_token",
        token,
        httponly=False,
        samesite="lax",
        path="/",
        secure=get_settings().cookie_secure,
    )


def ensure_csrf_cookie(response, request: Request) -> str:
    """Set csrf_token cookie if missing. Return the token value."""
    existing = request.cookies.get("csrf_token")
    if existing:
        return existing
    token = secrets.token_urlsafe(32)
    _set_csrf_cookie(response, token)
    return token


def prime_csrf_template_context(request: Request, context: dict) -> str:
    """Set context['csrf_token'] before TemplateResponse is built (template renders at construct time)."""
    existing = request.cookies.get("csrf_token")
    if existing:
        context["csrf_token"] = existing
        return existing
    token = secrets.token_urlsafe(32)
    context["csrf_token"] = token
    return token


def persist_csrf_cookie_if_new_session(response, request: Request, context: dict) -> None:
    """If the request had no csrf cookie, write context['csrf_token'] to Set-Cookie."""
    if request.cookies.get("csrf_token"):
        return
    token = context.get("csrf_token")
    if token:
        _set_csrf_cookie(response, token)


def validate_csrf(request: Request, form_token: str | None) -> bool:
    cookie_token = request.cookies.get("csrf_token")
    if not cookie_token or not form_token:
        return False
    return secrets.compare_digest(cookie_token, form_token)
