from __future__ import annotations

import io
import json
import re
from datetime import datetime, timezone
from urllib.parse import urlparse

from dataclasses import asdict

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.core.security import (
    create_access_token,
    create_backup_codes_token,
    create_mfa_pending_token,
)
from app.db.session import get_db
from app.services import (
    account_service,
    auth_service,
    mfa_service,
    password_generator_service,
    password_health_service,
    password_strength_service,
    vault_service,
)
from app.services import audit_service
from app.services.pwned_service import PwnedServiceUnavailableError, check_password_pwned
from app.web.auth import (
    clear_backup_codes_cookie,
    clear_auth_cookie,
    clear_mfa_pending_cookie,
    get_backup_codes_payload,
    get_mfa_pending_user_id,
    get_user_id_from_request,
    require_user_id,
    set_backup_codes_cookie,
    set_auth_cookie,
    set_mfa_pending_cookie,
)
from app.web.csrf import (
    persist_csrf_cookie_if_new_session,
    prime_csrf_template_context,
    validate_csrf,
)

router = APIRouter(prefix="/web", tags=["web"])
templates = Jinja2Templates(directory="app/templates")


def _client_ip(request: Request) -> str | None:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else None

_DISPLAY_KEYS = ("password", "url", "website", "username", "email", "login", "notes")

def _vault_plaintext_meta(plaintext: str) -> dict:
    """Parse vault plaintext for structured display on the view page."""
    result: dict = {"raw": plaintext, "is_json": False, "fields": {}}
    try:
        data = json.loads(plaintext)
        if isinstance(data, dict):
            result["is_json"] = True
            for key in _DISPLAY_KEYS:
                val = data.get(key)
                if val and isinstance(val, str) and val.strip():
                    result["fields"][key] = val
    except (json.JSONDecodeError, TypeError, ValueError):
        pass
    return result

templates.env.filters["vault_plaintext_meta"] = _vault_plaintext_meta


def _display_domain(url: str | None) -> str:
    """Extract the netloc from a URL for compact display."""
    if not url:
        return ""
    try:
        return urlparse(url).netloc or ""
    except Exception:
        return ""


templates.env.filters["display_domain"] = _display_domain


def _template_response(
    template_name: str,
    request: Request,
    context: dict,
    *,
    status_code: int = status.HTTP_200_OK,
):
    """Render a template with CSRF in context and Set-Cookie aligned (first-visit safe)."""
    prime_csrf_template_context(request, context)
    response = templates.TemplateResponse(request, template_name, context, status_code=status_code)
    persist_csrf_cookie_if_new_session(response, request, context)
    return response


def _validate_web_url(raw: str | None) -> tuple[str | None, str | None]:
    """Validate and normalise website_url from a form field.

    Returns (cleaned_value, error_message). error_message is None on success.
    """
    if raw is None:
        return None, None
    raw = raw.strip()
    if not raw:
        return None, None
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None, "Website URL must start with http:// or https:// and include a valid domain."
    return raw, None


def _clean_username(raw: str | None) -> str | None:
    if raw is None:
        return None
    raw = raw.strip()
    return raw if raw else None


def _generate_qr_svg(data: str) -> str:
    """Return inline SVG markup for the given data string."""
    import qrcode
    import qrcode.image.svg

    img = qrcode.make(data, image_factory=qrcode.image.svg.SvgPathImage)
    buf = io.BytesIO()
    img.save(buf)
    svg = buf.getvalue().decode("utf-8")
    svg = re.sub(r"<\?xml [^?]*\?>\s*", "", svg)
    return svg


def _csrf_error(request: Request):
    return _template_response(
        "login.html",
        request,
        {"request": request, "error": "Invalid or missing CSRF token.", "show_nav": False},
        status_code=status.HTTP_403_FORBIDDEN,
    )


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


# ---------------------------------------------------------------------------
# Auth pages
# ---------------------------------------------------------------------------

@router.get("/login")
def login_page(request: Request):
    return _template_response("login.html", request, {"request": request, "show_nav": False})


@router.post("/login")
async def login(request: Request, db: Session = Depends(get_db)):
    form = await request.form()
    if not validate_csrf(request, form.get("csrf_token")):
        return _csrf_error(request)

    email = str(form.get("email", "")).strip()
    password = str(form.get("password", ""))

    user = auth_service.authenticate_user(db, email, password)
    ip = _client_ip(request)
    if not user:
        audit_service.log_event(db, action="login.failure", detail=email, ip_address=ip)
        return _template_response(
            "login.html",
            request,
            {"request": request, "error": "Invalid credentials", "email": email, "show_nav": False},
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    if user.mfa_enabled:
        pending_token = create_mfa_pending_token(user.id)
        response = RedirectResponse(url="/web/mfa/verify", status_code=303)
        set_mfa_pending_cookie(response, pending_token)
        return response

    auth_service.reset_failed_logins(db, user)
    audit_service.log_event(db, action="login.success", user_id=user.id, ip_address=ip)
    token = create_access_token(user.id)
    response = RedirectResponse(url="/web/vault", status_code=303)
    set_auth_cookie(response, token)
    return response


@router.get("/register")
def register_page(request: Request):
    return _template_response("register.html", request, {"request": request, "show_nav": False})


@router.post("/register")
async def register(request: Request, db: Session = Depends(get_db)):
    form = await request.form()
    if not validate_csrf(request, form.get("csrf_token")):
        return _csrf_error(request)

    email = str(form.get("email", "")).strip()
    password = str(form.get("password", ""))

    existing = auth_service.get_user_by_email(db, email)
    if existing:
        return _template_response(
            "register.html",
            request,
            {"request": request, "error": "Email already registered", "email": email, "show_nav": False},
            status_code=status.HTTP_409_CONFLICT,
        )

    try:
        breach_count = check_password_pwned(password)
    except PwnedServiceUnavailableError:
        return _template_response(
            "register.html",
            request,
            {
                "request": request,
                "error": "Password breach check unavailable, please try again.",
                "email": email,
                "show_nav": False,
            },
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )
    if breach_count > 0:
        return _template_response(
            "register.html",
            request,
            {
                "request": request,
                "error": "This password has appeared in a data breach. Please choose a different password.",
                "email": email,
                "show_nav": False,
            },
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    user = auth_service.create_user(db, email, password)
    audit_service.log_event(db, action="register", user_id=user.id, ip_address=_client_ip(request))
    token = create_access_token(user.id)
    response = RedirectResponse(url="/web/vault", status_code=303)
    set_auth_cookie(response, token)
    return response


@router.post("/logout")
async def logout(request: Request, db: Session = Depends(get_db)):
    user_id = get_user_id_from_request(request)
    if user_id is not None:
        audit_service.log_event(db, action="logout", user_id=user_id, ip_address=_client_ip(request))
    response = RedirectResponse(url="/web/login", status_code=303)
    clear_auth_cookie(response)
    clear_mfa_pending_cookie(response)
    clear_backup_codes_cookie(response)
    return response


# ---------------------------------------------------------------------------
# Account pages
# ---------------------------------------------------------------------------

@router.get("/account")
def account_page(request: Request, db: Session = Depends(get_db)):
    user_id = require_user_id(request)
    if isinstance(user_id, RedirectResponse):
        return user_id

    user = auth_service.get_user_by_id(db, user_id)
    if not user:
        return RedirectResponse(url="/web/login", status_code=303)

    now = datetime.now(timezone.utc)
    locked_until = _as_utc(user.locked_until)
    lockout_message = None
    if locked_until and locked_until > now:
        lockout_message = (
            "Your account is temporarily locked due to failed login attempts. "
            f"Lockout ends at {locked_until.strftime('%Y-%m-%d %H:%M:%S UTC')}."
        )

    success = request.query_params.get("success") or ""
    return _template_response(
        "account.html",
        request,
        {
            "request": request,
            "user": user,
            "lockout_message": lockout_message,
            "success": success,
        },
    )


@router.get("/account/password")
def change_password_page(request: Request):
    user_id = require_user_id(request)
    if isinstance(user_id, RedirectResponse):
        return user_id
    return _template_response("change_password.html", request, {"request": request})


@router.post("/account/password")
async def change_password(request: Request, db: Session = Depends(get_db)):
    user_id = require_user_id(request)
    if isinstance(user_id, RedirectResponse):
        return user_id

    form = await request.form()
    if not validate_csrf(request, form.get("csrf_token")):
        return _template_response(
            "change_password.html",
            request,
            {"request": request, "error": "Invalid or missing CSRF token."},
            status_code=status.HTTP_403_FORBIDDEN,
        )

    current_password = str(form.get("current_password", ""))
    new_password = str(form.get("new_password", ""))
    confirm_new_password = str(form.get("confirm_new_password", ""))

    if new_password != confirm_new_password:
        return _template_response(
            "change_password.html",
            request,
            {"request": request, "error": "New password and confirmation do not match."},
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    try:
        breach_count = check_password_pwned(new_password)
    except PwnedServiceUnavailableError:
        return _template_response(
            "change_password.html",
            request,
            {"request": request, "error": "Password breach check unavailable, please try again."},
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )
    if breach_count > 0:
        return _template_response(
            "change_password.html",
            request,
            {
                "request": request,
                "error": "This password has appeared in a data breach. Please choose a different password.",
            },
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    ok, error_code = account_service.change_password(
        db=db,
        user_id=user_id,
        current_password=current_password,
        new_password=new_password,
    )
    if not ok:
        message = "Unable to change password."
        status_code = status.HTTP_400_BAD_REQUEST
        if error_code == "invalid_current_password":
            message = "Current password is incorrect."
        elif error_code == "user_not_found":
            message = "Account not found."
            status_code = status.HTTP_404_NOT_FOUND
        return _template_response(
            "change_password.html",
            request,
            {"request": request, "error": message},
            status_code=status_code,
        )

    audit_service.log_event(db, action="password.change", user_id=user_id, ip_address=_client_ip(request))
    return RedirectResponse(url="/web/account?success=password_changed", status_code=303)


# ---------------------------------------------------------------------------
# Password health dashboard
# ---------------------------------------------------------------------------

@router.get("/account/password-health")
def password_health_page(request: Request, db: Session = Depends(get_db)):
    user_id = require_user_id(request)
    if isinstance(user_id, RedirectResponse):
        return user_id

    summary = password_health_service.analyze_user_password_health(db, user_id)
    return _template_response(
        "password_health.html",
        request,
        {"request": request, "summary": summary},
    )


# ---------------------------------------------------------------------------
# Password utility JSON endpoints
# ---------------------------------------------------------------------------

@router.get("/api/generate-password")
def api_generate_password(request: Request):
    length = int(request.query_params.get("length", "20"))
    use_upper = request.query_params.get("upper", "1") == "1"
    use_lower = request.query_params.get("lower", "1") == "1"
    use_digits = request.query_params.get("digits", "1") == "1"
    use_symbols = request.query_params.get("symbols", "1") == "1"

    try:
        pw = password_generator_service.generate_password(
            length=length,
            use_upper=use_upper,
            use_lower=use_lower,
            use_digits=use_digits,
            use_symbols=use_symbols,
        )
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)

    return JSONResponse({"password": pw})


@router.post("/api/score-password")
async def api_score_password(request: Request, db: Session = Depends(get_db)):
    csrf_header = request.headers.get("X-CSRF-Token")
    if not validate_csrf(request, csrf_header):
        return JSONResponse({"error": "Invalid CSRF token"}, status_code=403)

    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)

    password = body.get("password", "")
    context = body.get("context", "generic")

    if not password:
        return JSONResponse({"error": "Password is required"}, status_code=400)

    if context == "vault":
        user_id = require_user_id(request)
        if isinstance(user_id, RedirectResponse):
            return JSONResponse({"error": "Authentication required"}, status_code=401)
        result = password_strength_service.score_vault_password(db, user_id, password)
    else:
        result = password_strength_service.score_password(password)

    return JSONResponse(asdict(result))


# ---------------------------------------------------------------------------
# MFA verify (login step 2)
# ---------------------------------------------------------------------------

@router.get("/mfa/verify")
def mfa_verify_page(request: Request):
    if get_mfa_pending_user_id(request) is None:
        return RedirectResponse(url="/web/login", status_code=303)
    return _template_response(
        "mfa_verify.html",
        request,
        {"request": request, "show_nav": False},
    )


@router.post("/mfa/verify")
async def mfa_verify(request: Request, db: Session = Depends(get_db)):
    form = await request.form()
    if not validate_csrf(request, form.get("csrf_token")):
        return _csrf_error(request)

    user_id = get_mfa_pending_user_id(request)
    if user_id is None:
        return RedirectResponse(url="/web/login", status_code=303)

    code = str(form.get("code", "")).strip()
    ip = _client_ip(request)
    if not mfa_service.verify_mfa_challenge(db, user_id, code):
        audit_service.log_event(db, action="mfa.verify.failure", user_id=user_id, ip_address=ip)
        return _template_response(
            "mfa_verify.html",
            request,
            {"request": request, "error": "Invalid code. Try again.", "show_nav": False},
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    user = auth_service.get_user_by_id(db, user_id)
    if user:
        auth_service.reset_failed_logins(db, user)

    audit_service.log_event(db, action="login.success", user_id=user_id, detail="mfa", ip_address=ip)
    token = create_access_token(user_id)
    response = RedirectResponse(url="/web/vault", status_code=303)
    set_auth_cookie(response, token)
    clear_mfa_pending_cookie(response)
    return response


# ---------------------------------------------------------------------------
# MFA setup / disable
# ---------------------------------------------------------------------------

@router.get("/mfa/setup")
def mfa_setup_page(request: Request, db: Session = Depends(get_db)):
    user_id = require_user_id(request)
    if isinstance(user_id, RedirectResponse):
        return user_id

    try:
        secret, provisioning_uri = mfa_service.begin_mfa_setup(db, user_id)
    except mfa_service.MfaAlreadyEnabledError:
        return RedirectResponse(url="/web/vault", status_code=303)

    qr_svg = _generate_qr_svg(provisioning_uri)
    return _template_response(
        "mfa_setup.html",
        request,
        {
            "request": request,
            "secret": secret,
            "provisioning_uri": provisioning_uri,
            "qr_svg": qr_svg,
        },
    )


@router.post("/mfa/setup")
async def mfa_setup_confirm(request: Request, db: Session = Depends(get_db)):
    user_id = require_user_id(request)
    if isinstance(user_id, RedirectResponse):
        return user_id

    form = await request.form()
    if not validate_csrf(request, form.get("csrf_token")):
        return _csrf_error(request)

    otp = str(form.get("otp", "")).strip()
    codes = mfa_service.confirm_mfa_setup(db, user_id, otp)
    if codes is not None:
        audit_service.log_event(db, action="mfa.enable", user_id=user_id, ip_address=_client_ip(request))
    if codes is None:
        try:
            secret, provisioning_uri = mfa_service.begin_mfa_setup(db, user_id)
        except mfa_service.MfaAlreadyEnabledError:
            return RedirectResponse(url="/web/vault", status_code=303)
        qr_svg = _generate_qr_svg(provisioning_uri)
        return _template_response(
            "mfa_setup.html",
            request,
            {
                "request": request,
                "secret": secret,
                "provisioning_uri": provisioning_uri,
                "qr_svg": qr_svg,
                "error": "Invalid code. Scan QR again and retry.",
            },
        )

    return _template_response(
        "mfa_backup_codes.html",
        request,
        {"request": request, "codes": codes, "download_available": False},
    )


@router.get("/mfa/disable")
def mfa_disable_page(request: Request, db: Session = Depends(get_db)):
    user_id = require_user_id(request)
    if isinstance(user_id, RedirectResponse):
        return user_id
    return _template_response("mfa_disable.html", request, {"request": request})


@router.post("/mfa/disable")
async def mfa_disable(request: Request, db: Session = Depends(get_db)):
    user_id = require_user_id(request)
    if isinstance(user_id, RedirectResponse):
        return user_id

    form = await request.form()
    if not validate_csrf(request, form.get("csrf_token")):
        return _csrf_error(request)

    code = str(form.get("code", "")).strip()
    if not mfa_service.disable_mfa(db, user_id, code):
        return _template_response(
            "mfa_disable.html",
            request,
            {"request": request, "error": "Invalid code."},
        )

    audit_service.log_event(db, action="mfa.disable", user_id=user_id, ip_address=_client_ip(request))
    return RedirectResponse(url="/web/vault", status_code=303)


# ---------------------------------------------------------------------------
# MFA backup codes regeneration
# ---------------------------------------------------------------------------

@router.get("/mfa/backup-codes/regenerate")
def mfa_regenerate_backup_codes_page(request: Request, db: Session = Depends(get_db)):
    user_id = require_user_id(request)
    if isinstance(user_id, RedirectResponse):
        return user_id

    user = auth_service.get_user_by_id(db, user_id)
    if not user or not user.mfa_enabled:
        return RedirectResponse(url="/web/account", status_code=303)

    return _template_response(
        "mfa_regenerate_backup_codes.html",
        request,
        {"request": request},
    )


@router.post("/mfa/backup-codes/regenerate")
async def mfa_regenerate_backup_codes(request: Request, db: Session = Depends(get_db)):
    user_id = require_user_id(request)
    if isinstance(user_id, RedirectResponse):
        return user_id

    form = await request.form()
    if not validate_csrf(request, form.get("csrf_token")):
        return _template_response(
            "mfa_regenerate_backup_codes.html",
            request,
            {"request": request, "error": "Invalid or missing CSRF token."},
            status_code=status.HTTP_403_FORBIDDEN,
        )

    user = auth_service.get_user_by_id(db, user_id)
    if not user or not user.mfa_enabled:
        return RedirectResponse(url="/web/account", status_code=303)

    code = str(form.get("code", "")).strip()
    if not mfa_service.verify_mfa_challenge(db, user_id, code):
        return _template_response(
            "mfa_regenerate_backup_codes.html",
            request,
            {"request": request, "error": "Invalid code."},
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    try:
        codes = account_service.regenerate_backup_codes(db, user_id)
    except account_service.MfaNotEnabledError:
        return RedirectResponse(url="/web/account", status_code=303)

    backup_codes_token = create_backup_codes_token(user_id, codes, expires_minutes=5)
    ctx = {
        "request": request,
        "codes": codes,
        "download_available": True,
        "download_url": "/web/mfa/backup-codes/download",
    }
    prime_csrf_template_context(request, ctx)
    response = templates.TemplateResponse(request, "mfa_backup_codes.html", ctx)
    set_backup_codes_cookie(response, backup_codes_token)
    persist_csrf_cookie_if_new_session(response, request, ctx)
    return response


@router.get("/mfa/backup-codes/download")
def mfa_download_backup_codes(request: Request):
    user_id = require_user_id(request)
    if isinstance(user_id, RedirectResponse):
        return user_id

    payload = get_backup_codes_payload(request)
    if not payload:
        response = RedirectResponse(url="/web/account", status_code=303)
        clear_backup_codes_cookie(response)
        return response

    try:
        payload_user_id = int(payload["sub"])
    except (KeyError, TypeError, ValueError):
        payload_user_id = None
    if payload_user_id != user_id:
        response = RedirectResponse(url="/web/account", status_code=303)
        clear_backup_codes_cookie(response)
        return response

    codes = payload.get("codes")
    if not isinstance(codes, list) or not codes:
        response = RedirectResponse(url="/web/account", status_code=303)
        clear_backup_codes_cookie(response)
        return response

    content = "\n".join(codes) + "\n"
    response = PlainTextResponse(content, media_type="text/plain")
    response.headers["Content-Disposition"] = 'attachment; filename="yourvault-backup-codes.txt"'
    response.headers["Cache-Control"] = "no-store"
    clear_backup_codes_cookie(response)
    return response


# ---------------------------------------------------------------------------
# Vault pages
# ---------------------------------------------------------------------------

@router.get("/vault")
def vault_list(request: Request, db: Session = Depends(get_db)):
    user_id = require_user_id(request)
    if isinstance(user_id, RedirectResponse):
        return user_id

    kind = request.query_params.get("kind") or None
    q = request.query_params.get("q") or None
    favorite_param = request.query_params.get("favorite")
    if kind is not None and not kind.strip():
        kind = None
    if q is not None and not q.strip():
        q = None
    favorite = True if favorite_param == "1" else None

    items = vault_service.list_items(db=db, user_id=user_id, kind=kind, q=q, favorite=favorite)
    return _template_response(
        "vault_list.html",
        request,
        {
            "request": request,
            "items": items,
            "kind": kind or "",
            "q": q or "",
            "favorite": favorite,
        },
    )


@router.get("/vault/new")
def vault_new_page(request: Request):
    user_id = require_user_id(request)
    if isinstance(user_id, RedirectResponse):
        return user_id
    return _template_response("vault_create.html", request, {"request": request})


@router.post("/vault/new")
async def vault_create(request: Request, db: Session = Depends(get_db)):
    user_id = require_user_id(request)
    if isinstance(user_id, RedirectResponse):
        return user_id

    form = await request.form()
    if not validate_csrf(request, form.get("csrf_token")):
        return _csrf_error(request)

    name = str(form.get("name", "")).strip()
    kind = str(form.get("kind", "")).strip()
    plaintext = str(form.get("plaintext", ""))
    raw_url = form.get("website_url")
    website_url, url_error = _validate_web_url(str(raw_url) if raw_url else None)
    login_username = _clean_username(str(form.get("login_username", "")) or None)

    if url_error:
        return _template_response(
            "vault_create.html",
            request,
            {
                "request": request,
                "error": url_error,
                "name": name,
                "kind": kind,
                "plaintext": plaintext,
                "website_url": str(raw_url or ""),
                "login_username": login_username or "",
            },
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    try:
        new_item = vault_service.create_item(
            db=db,
            user_id=user_id,
            name=name,
            kind=kind,
            plaintext=plaintext,
            website_url=website_url,
            login_username=login_username,
        )
    except vault_service.VaultItemConflictError:
        return _template_response(
            "vault_create.html",
            request,
            {
                "request": request,
                "error": "An item with that name already exists.",
                "name": name,
                "kind": kind,
                "plaintext": plaintext,
                "website_url": website_url or "",
                "login_username": login_username or "",
            },
            status_code=status.HTTP_409_CONFLICT,
        )

    audit_service.log_event(
        db, action="vault.create", user_id=user_id,
        detail=f"id={new_item.id} name={name}", ip_address=_client_ip(request),
    )
    return RedirectResponse(url="/web/vault", status_code=303)


@router.get("/vault/{item_id}")
def vault_view(item_id: int, request: Request, db: Session = Depends(get_db)):
    user_id = require_user_id(request)
    if isinstance(user_id, RedirectResponse):
        return user_id

    item = vault_service.get_item(db=db, user_id=user_id, item_id=item_id)
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vault item not found")
    try:
        plaintext = vault_service.decrypt_item(item, user_id=user_id)
    except vault_service.VaultItemNotFoundError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vault item not found")

    vault_meta = _vault_plaintext_meta(plaintext)

    return _template_response(
        "vault_view.html",
        request,
        {"request": request, "item": item, "vault_meta": vault_meta},
    )


@router.get("/vault/{item_id}/secret")
def vault_item_secret_json(item_id: int, request: Request, db: Session = Depends(get_db)):
    """Return decrypted plaintext as JSON (not embedded in HTML). Requires session cookie."""
    user_id = get_user_id_from_request(request)
    if user_id is None:
        return JSONResponse({"error": "Authentication required"}, status_code=401)

    item = vault_service.get_item(db=db, user_id=user_id, item_id=item_id)
    if not item:
        return JSONResponse({"error": "Not found"}, status_code=404)

    try:
        plaintext = vault_service.decrypt_item(item, user_id=user_id)
    except vault_service.VaultItemNotFoundError:
        return JSONResponse({"error": "Not found"}, status_code=404)

    return JSONResponse({"plaintext": plaintext})


@router.get("/vault/{item_id}/edit")
def vault_edit_page(item_id: int, request: Request, db: Session = Depends(get_db)):
    user_id = require_user_id(request)
    if isinstance(user_id, RedirectResponse):
        return user_id

    item = vault_service.get_item(db=db, user_id=user_id, item_id=item_id)
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vault item not found")
    from_health = request.query_params.get("from_health") == "1"
    return _template_response(
        "vault_edit.html",
        request,
        {
            "request": request,
            "item": item,
            "name": item.name,
            "kind": item.kind,
            "website_url": item.website_url or "",
            "login_username": item.login_username or "",
            "from_health": from_health,
        },
    )


@router.post("/vault/{item_id}/edit")
async def vault_edit(item_id: int, request: Request, db: Session = Depends(get_db)):
    user_id = require_user_id(request)
    if isinstance(user_id, RedirectResponse):
        return user_id

    form = await request.form()
    if not validate_csrf(request, form.get("csrf_token")):
        return _csrf_error(request)

    item = vault_service.get_item(db=db, user_id=user_id, item_id=item_id)
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vault item not found")

    name = str(form.get("name", "")).strip()
    kind = str(form.get("kind", "")).strip()
    plaintext = str(form.get("plaintext", ""))
    raw_url = form.get("website_url")
    website_url, url_error = _validate_web_url(str(raw_url) if raw_url else None)
    login_username = _clean_username(str(form.get("login_username", "")) or None)

    if url_error:
        return _template_response(
            "vault_edit.html",
            request,
            {
                "request": request,
                "item": item,
                "name": name,
                "kind": kind,
                "website_url": str(raw_url or ""),
                "login_username": login_username or "",
                "error": url_error,
            },
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    if plaintext.strip():
        updated = vault_service.update_plaintext(
            db=db, user_id=user_id, item_id=item_id, plaintext=plaintext
        )
        if not updated:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vault item not found")

    name_changed = name and name != item.name
    kind_changed = kind and kind != item.kind
    url_changed = website_url != (item.website_url or None)
    user_changed = login_username != (item.login_username or None)

    if name_changed or kind_changed or url_changed or user_changed:
        try:
            item = vault_service.patch_item(
                db=db,
                user_id=user_id,
                item_id=item_id,
                name=name if name_changed else None,
                kind=kind if kind_changed else None,
                website_url=website_url if url_changed else vault_service._UNSET,
                login_username=login_username if user_changed else vault_service._UNSET,
            )
        except vault_service.VaultItemConflictError:
            return _template_response(
                "vault_edit.html",
                request,
                {
                    "request": request,
                    "item": item,
                    "name": name,
                    "kind": kind,
                    "website_url": website_url or "",
                    "login_username": login_username or "",
                    "error": "An item with that name already exists.",
                },
                status_code=status.HTTP_409_CONFLICT,
            )
        if not item:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vault item not found")

    audit_service.log_event(
        db, action="vault.edit", user_id=user_id,
        detail=f"id={item_id}", ip_address=_client_ip(request),
    )
    return RedirectResponse(url=f"/web/vault/{item_id}", status_code=303)


@router.post("/vault/{item_id}/favorite")
async def vault_toggle_favorite(item_id: int, request: Request, db: Session = Depends(get_db)):
    user_id = require_user_id(request)
    if isinstance(user_id, RedirectResponse):
        return user_id

    form = await request.form()
    if not validate_csrf(request, form.get("csrf_token")):
        return _csrf_error(request)

    vault_service.toggle_favorite(db=db, user_id=user_id, item_id=item_id)
    referer = request.headers.get("referer")
    return RedirectResponse(url=referer or "/web/vault", status_code=303)


@router.post("/vault/{item_id}/delete")
async def vault_delete(item_id: int, request: Request, db: Session = Depends(get_db)):
    user_id = require_user_id(request)
    if isinstance(user_id, RedirectResponse):
        return user_id

    form = await request.form()
    if not validate_csrf(request, form.get("csrf_token")):
        return _csrf_error(request)

    vault_service.delete_item(db=db, user_id=user_id, item_id=item_id)
    audit_service.log_event(
        db, action="vault.delete", user_id=user_id,
        detail=f"id={item_id}", ip_address=_client_ip(request),
    )
    return RedirectResponse(url="/web/vault", status_code=303)


# ---------------------------------------------------------------------------
# Audit log
# ---------------------------------------------------------------------------

@router.get("/account/audit-log")
def audit_log_page(request: Request, db: Session = Depends(get_db)):
    user_id = require_user_id(request)
    if isinstance(user_id, RedirectResponse):
        return user_id

    entries = audit_service.get_user_events(db, user_id, limit=100)
    chain_result = audit_service.verify_chain(db, user_id=user_id)
    return _template_response(
        "audit_log.html",
        request,
        {
            "request": request,
            "entries": entries,
            "chain": chain_result,
        },
    )
