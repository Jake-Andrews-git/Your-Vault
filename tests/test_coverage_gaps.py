# Targeted tests for modules that previously had low coverage.

from __future__ import annotations

import base64
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import httpx
import pytest
import pyotp
from fastapi.testclient import TestClient
from starlette.requests import Request
from starlette.responses import Response

from sqlalchemy import select

from app.core.config import Settings
from app.core.security import (
    create_access_token,
    create_backup_codes_token,
    create_mfa_pending_token,
    hash_password,
)
from app.main import app
from app.models.user import User
from app.schemas.vault import VaultItemCreate
import app.services.auth_service as auth_service_impl
from app.services import account_service, auth_service, mfa_service
from app.web import auth as web_auth
from app.web import csrf as web_csrf


def test_settings_rejects_invalid_base64_crypto_key(monkeypatch):
    # Env vars override init kwargs for BaseSettings; drive this test via env only.
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    monkeypatch.setenv("JWT_SECRET_KEY", "k")
    monkeypatch.setenv("CRYPTO_KEY_B64", "!!!")
    s = Settings()
    with pytest.raises(ValueError, match="base64"):
        s.get_crypto_key()


def test_settings_rejects_wrong_length_crypto_key(monkeypatch):
    short_b64 = base64.b64encode(b"x" * 16).decode("ascii")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    monkeypatch.setenv("JWT_SECRET_KEY", "k")
    monkeypatch.setenv("CRYPTO_KEY_B64", short_b64)
    s = Settings()
    with pytest.raises(ValueError, match="32 bytes"):
        s.get_crypto_key()


def test_lifespan_validates_crypto_key():
    with TestClient(app):
        pass


def test_auth_me_401_when_user_deleted(client):
    client.post("/auth/register", json={"email": "gone@example.com", "password": "password123"})
    login = client.post(
        "/auth/login",
        data={"username": "gone@example.com", "password": "password123"},
    )
    token = login.json()["access_token"]

    from tests.conftest import TestingSessionLocal

    db = TestingSessionLocal()
    try:
        u = db.scalar(select(User).where(User.email == "gone@example.com"))
        db.delete(u)
        db.commit()
    finally:
        db.close()

    r = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401


def test_authenticate_user_unknown_email():
    from tests.conftest import TestingSessionLocal

    db = TestingSessionLocal()
    try:
        assert auth_service.authenticate_user(db, "missing@example.com", "x") is None
    finally:
        db.close()


def test_as_utc_astimezone_branch_for_non_utc_tz():
    est = timezone(timedelta(hours=-5))
    dt = datetime(2020, 6, 1, 12, 0, 0, tzinfo=est)
    out = auth_service_impl._as_utc(dt)
    assert out == dt.astimezone(timezone.utc)


def test_as_utc_converts_timezone_aware_locked_until():
    from tests.conftest import TestingSessionLocal

    db = TestingSessionLocal()
    try:
        suffix = uuid.uuid4().hex[:8]
        user = User(email=f"tzlock_{suffix}@example.com", password_hash=hash_password("secret"))
        db.add(user)
        db.commit()
        db.refresh(user)
        est = timezone(timedelta(hours=-5))
        user.locked_until = datetime(2035, 1, 1, 12, 0, 0, tzinfo=est)
        db.commit()
        assert auth_service.authenticate_user(db, user.email, "wrong") is None
    finally:
        db.close()


def test_web_auth_cookie_helpers():
    resp = Response()
    web_auth.set_auth_cookie(resp, "tok")
    web_auth.clear_auth_cookie(resp)
    web_auth.set_mfa_pending_cookie(resp, "mfa")
    web_auth.clear_mfa_pending_cookie(resp)
    web_auth.set_backup_codes_cookie(resp, "bc")
    web_auth.clear_backup_codes_cookie(resp)


def test_web_auth_get_payloads_invalid_tokens():
    scope = {
        "type": "http",
        "headers": [[b"cookie", b"access_token=not-a-jwt"]],
        "method": "GET",
        "path": "/",
    }
    req = Request(scope)
    assert web_auth.get_user_id_from_request(req) is None
    assert web_auth.get_mfa_pending_user_id(req) is None
    assert web_auth.get_backup_codes_payload(req) is None


def test_web_auth_wrong_token_shape_returns_none():
    access = create_access_token(1)
    scope = {
        "type": "http",
        "headers": [[b"cookie", f"backup_codes_token={access}".encode("ascii")]],
        "method": "GET",
        "path": "/",
    }
    assert web_auth.get_backup_codes_payload(Request(scope)) is None

    scope2 = {
        "type": "http",
        "headers": [[b"cookie", f"mfa_pending={access}".encode("ascii")]],
        "method": "GET",
        "path": "/",
    }
    assert web_auth.get_mfa_pending_user_id(Request(scope2)) is None


def test_web_auth_get_payloads_valid_tokens():
    uid = 4242
    access = create_access_token(uid)
    pending = create_mfa_pending_token(uid)
    backup = create_backup_codes_token(uid, ["AA11BB22", "CC33DD44"])

    def req_with(cookie: str) -> Request:
        return Request(
            {
                "type": "http",
                "headers": [[b"cookie", cookie.encode("ascii")]],
                "method": "GET",
                "path": "/",
            }
        )

    assert web_auth.get_user_id_from_request(req_with(f"access_token={access}")) == uid
    assert web_auth.get_mfa_pending_user_id(req_with(f"mfa_pending={pending}")) == uid
    payload = web_auth.get_backup_codes_payload(req_with(f"backup_codes_token={backup}"))
    assert payload is not None
    assert payload.get("codes") == ["AA11BB22", "CC33DD44"]


def test_ensure_csrf_cookie_sets_when_missing():
    scope = {"type": "http", "headers": [], "method": "GET", "path": "/"}
    req = Request(scope)
    resp = Response()
    token = web_csrf.ensure_csrf_cookie(resp, req)
    assert len(token) > 10
    assert "csrf_token" in resp.headers.get("set-cookie", "").lower()


def test_ensure_csrf_cookie_reuses_existing():
    scope = {
        "type": "http",
        "headers": [[b"cookie", b"csrf_token=existing-token"]],
        "method": "GET",
        "path": "/",
    }
    req = Request(scope)
    resp = Response()
    assert web_csrf.ensure_csrf_cookie(resp, req) == "existing-token"


def test_account_service_change_password_user_missing():
    from tests.conftest import TestingSessionLocal

    db = TestingSessionLocal()
    try:
        ok, err = account_service.change_password(db, 999_999, "a", "b")
        assert ok is False
        assert err == "user_not_found"
    finally:
        db.close()


def test_account_service_change_password_wrong_current():
    from tests.conftest import TestingSessionLocal

    db = TestingSessionLocal()
    try:
        suffix = uuid.uuid4().hex[:8]
        u = User(email=f"acctsvc_{suffix}@example.com", password_hash=hash_password("right"))
        db.add(u)
        db.commit()
        db.refresh(u)
        ok, err = account_service.change_password(db, int(u.id), "wrong", "newpass123")
        assert ok is False
        assert err == "invalid_current_password"
    finally:
        db.close()


def test_account_service_regenerate_backup_codes_errors():
    from tests.conftest import TestingSessionLocal

    db = TestingSessionLocal()
    try:
        with pytest.raises(ValueError):
            account_service.regenerate_backup_codes(db, 999_999)
        suffix = uuid.uuid4().hex[:8]
        u = User(email=f"nomfa_{suffix}@example.com", password_hash=hash_password("p"), mfa_enabled=False)
        db.add(u)
        db.commit()
        db.refresh(u)
        with pytest.raises(account_service.MfaNotEnabledError):
            account_service.regenerate_backup_codes(db, int(u.id))
    finally:
        db.close()


def test_mfa_begin_unknown_user():
    from tests.conftest import TestingSessionLocal

    db = TestingSessionLocal()
    try:
        with pytest.raises(ValueError, match="User not found"):
            mfa_service.begin_mfa_setup(db, 999_999)
    finally:
        db.close()


def test_mfa_confirm_returns_none_without_setup():
    from tests.conftest import TestingSessionLocal

    db = TestingSessionLocal()
    try:
        suffix = uuid.uuid4().hex[:8]
        u = User(email=f"nosecret_{suffix}@example.com", password_hash=hash_password("p"), mfa_enabled=False)
        db.add(u)
        db.commit()
        db.refresh(u)
        assert mfa_service.confirm_mfa_setup(db, int(u.id), "123456") is None
    finally:
        db.close()


def test_mfa_disable_mfa_success():
    from tests.conftest import TestingSessionLocal

    db = TestingSessionLocal()
    try:
        suffix = uuid.uuid4().hex[:8]
        u = User(email=f"dis_{suffix}@mfa.com", password_hash=hash_password("p"), mfa_enabled=False)
        db.add(u)
        db.commit()
        db.refresh(u)
        uid = int(u.id)
        secret, _ = mfa_service.begin_mfa_setup(db, uid)
        totp = pyotp.TOTP(secret)
        mfa_service.confirm_mfa_setup(db, uid, totp.now())
        assert mfa_service.disable_mfa(db, uid, totp.now()) is True
        db.refresh(u)
        assert u.mfa_enabled is False
    finally:
        db.close()


def test_confirm_mfa_setup_returns_none_when_already_enabled():
    from tests.conftest import TestingSessionLocal

    db = TestingSessionLocal()
    try:
        suffix = uuid.uuid4().hex[:8]
        u = User(email=f"dblconf_{suffix}@mfa.com", password_hash=hash_password("p"), mfa_enabled=False)
        db.add(u)
        db.commit()
        db.refresh(u)
        uid = int(u.id)
        secret, _ = mfa_service.begin_mfa_setup(db, uid)
        assert mfa_service.confirm_mfa_setup(db, uid, pyotp.TOTP(secret).now()) is not None
        assert mfa_service.confirm_mfa_setup(db, uid, pyotp.TOTP(secret).now()) is None
    finally:
        db.close()


def test_confirm_mfa_setup_returns_none_on_bad_otp():
    from tests.conftest import TestingSessionLocal

    db = TestingSessionLocal()
    try:
        suffix = uuid.uuid4().hex[:8]
        u = User(email=f"badotp_{suffix}@mfa.com", password_hash=hash_password("p"), mfa_enabled=False)
        db.add(u)
        db.commit()
        db.refresh(u)
        uid = int(u.id)
        mfa_service.begin_mfa_setup(db, uid)
        assert mfa_service.confirm_mfa_setup(db, uid, "000000") is None
    finally:
        db.close()


def test_confirm_mfa_setup_returns_none_on_decrypt_failure():
    from tests.conftest import TestingSessionLocal

    db = TestingSessionLocal()
    try:
        suffix = uuid.uuid4().hex[:8]
        u = User(email=f"baddec_{suffix}@mfa.com", password_hash=hash_password("p"), mfa_enabled=False)
        db.add(u)
        db.commit()
        db.refresh(u)
        uid = int(u.id)
        mfa_service.begin_mfa_setup(db, uid)
        row = db.get(User, uid)
        assert row is not None
        row.mfa_ciphertext_b64 = "dGVzdA=="
        db.commit()
        assert mfa_service.confirm_mfa_setup(db, uid, "123456") is None
    finally:
        db.close()


def test_verify_mfa_challenge_false_without_user():
    from tests.conftest import TestingSessionLocal

    db = TestingSessionLocal()
    try:
        assert mfa_service.verify_mfa_challenge(db, 999_999_999, "123456") is False
    finally:
        db.close()


def test_verify_mfa_challenge_backup_after_decrypt_failure():
    from tests.conftest import TestingSessionLocal

    db = TestingSessionLocal()
    try:
        suffix = uuid.uuid4().hex[:8]
        u = User(email=f"bkdec_{suffix}@mfa.com", password_hash=hash_password("p"), mfa_enabled=False)
        db.add(u)
        db.commit()
        db.refresh(u)
        uid = int(u.id)
        secret, _ = mfa_service.begin_mfa_setup(db, uid)
        codes = mfa_service.confirm_mfa_setup(db, uid, pyotp.TOTP(secret).now())
        assert codes is not None
        row = db.get(User, uid)
        assert row is not None
        row.mfa_nonce_b64 = base64.b64encode(b"012345678901").decode("ascii")
        row.mfa_ciphertext_b64 = base64.b64encode(b"tampered").decode("ascii")
        db.commit()
        assert mfa_service.verify_mfa_challenge(db, uid, codes[0]) is True
    finally:
        db.close()


def test_mfa_disable_mfa_rejects_bad_code():
    from tests.conftest import TestingSessionLocal

    db = TestingSessionLocal()
    try:
        suffix = uuid.uuid4().hex[:8]
        u = User(email=f"disbad_{suffix}@mfa.com", password_hash=hash_password("p"), mfa_enabled=False)
        db.add(u)
        db.commit()
        db.refresh(u)
        uid = int(u.id)
        secret, _ = mfa_service.begin_mfa_setup(db, uid)
        totp = pyotp.TOTP(secret)
        mfa_service.confirm_mfa_setup(db, uid, totp.now())
        assert mfa_service.disable_mfa(db, uid, "000000") is False
    finally:
        db.close()


def test_pwned_cache_expires_and_reparses():
    from app.services import pwned_service

    pwned_service._CACHE.clear()

    class FakeResp:
        status_code = 200
        text = "AAA:1\n\nBBB:2"

        def raise_for_status(self):
            return None

    times = {"t": 0.0}

    def fake_mono():
        return times["t"]

    pw = "same-prefix-password-xyz"

    with patch("app.services.pwned_service.httpx.get", return_value=FakeResp()), patch(
        "app.services.pwned_service.get_settings"
    ) as mock_settings, patch("app.services.pwned_service.time.monotonic", fake_mono):
        mock_settings.return_value.pwned_passwords_enabled = True
        mock_settings.return_value.pwned_timeout_seconds = 3
        assert pwned_service.check_password_pwned(pw) == 0
        times["t"] = pwned_service._CACHE_TTL + 1
        assert pwned_service.check_password_pwned(pw) == 0


def test_pwned_second_call_uses_cache():
    from app.services import pwned_service

    pwned_service._CACHE.clear()
    calls = []

    def fake_get(url, **_kwargs):
        calls.append(url)
        r = MagicMock(spec=httpx.Response)
        r.status_code = 200
        r.text = "00000:1\n"
        r.raise_for_status = MagicMock()
        return r

    with patch("app.services.pwned_service.httpx.get", side_effect=fake_get), patch(
        "app.services.pwned_service.get_settings"
    ) as mock_settings:
        mock_settings.return_value.pwned_passwords_enabled = True
        mock_settings.return_value.pwned_timeout_seconds = 3
        safe_pw = "unique-cache-test-pw-xyz"
        pwned_service.check_password_pwned(safe_pw)
        pwned_service.check_password_pwned(safe_pw)
    assert len(calls) == 1


def test_vault_item_create_validators_trim_empty_optional_fields():
    m = VaultItemCreate(name="n", kind="password", plaintext="x", website_url="   ", login_username="  ")
    assert m.website_url is None
    assert m.login_username is None


def test_vault_item_create_optional_none_coercion():
    m = VaultItemCreate(name="n", kind="password", plaintext="x", website_url=None, login_username=None)
    assert m.website_url is None
    assert m.login_username is None
