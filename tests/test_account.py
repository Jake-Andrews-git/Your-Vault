from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pyotp

from app.core.security import verify_password
from app.models.user import User
from app.services.pwned_service import PwnedServiceUnavailableError
from tests.conftest import TestingSessionLocal


def _register_and_login_cookie(client, email: str, password: str) -> str:
    register_response = client.post("/auth/register", json={"email": email, "password": password})
    assert register_response.status_code == 201

    login_response = client.post("/auth/login", data={"username": email, "password": password})
    assert login_response.status_code == 200
    token = login_response.json()["access_token"]
    client.cookies.set("access_token", token)
    return token


def _get_csrf_token(client, path: str) -> str:
    response = client.get(path)
    assert response.status_code == 200
    token = client.cookies.get("csrf_token")
    assert token
    return token


def _enable_mfa_for_user(user_id: int) -> str:
    from app.services import mfa_service

    db = TestingSessionLocal()
    try:
        secret, _ = mfa_service.begin_mfa_setup(db, user_id)
        code = pyotp.TOTP(secret).now()
        backup_codes = mfa_service.confirm_mfa_setup(db, user_id, code)
        assert backup_codes is not None
        return secret
    finally:
        db.close()


def test_web_change_password_success_updates_hash_and_login(client):
    email = "success@example.com"
    old_password = "old-password-123"
    new_password = "new-password-123"

    token = _register_and_login_cookie(client, email, old_password)
    user_id = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"}).json()["id"]

    db = TestingSessionLocal()
    try:
        user = db.get(User, user_id)
        assert user is not None
        old_hash = user.password_hash
        user.failed_login_count = 4
        user.locked_until = datetime.now(timezone.utc) + timedelta(minutes=10)
        db.commit()
    finally:
        db.close()

    csrf_token = _get_csrf_token(client, "/web/account/password")
    response = client.post(
        "/web/account/password",
        data={
            "csrf_token": csrf_token,
            "current_password": old_password,
            "new_password": new_password,
            "confirm_new_password": new_password,
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/web/account?success=password_changed"

    db = TestingSessionLocal()
    try:
        user = db.get(User, user_id)
        assert user is not None
        assert user.password_hash != old_hash
        assert verify_password(new_password, user.password_hash) is True
        assert user.failed_login_count == 0
        assert user.locked_until is None
    finally:
        db.close()

    old_login = client.post("/auth/login", data={"username": email, "password": old_password})
    assert old_login.status_code == 401
    new_login = client.post("/auth/login", data={"username": email, "password": new_password})
    assert new_login.status_code == 200


def test_web_change_password_blocked_when_pwned(client):
    email = "acct_pwned@example.com"
    current_password = "current-password"
    new_password = "breached-password"

    token = _register_and_login_cookie(client, email, current_password)
    user_id = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"}).json()["id"]

    csrf_token = _get_csrf_token(client, "/web/account/password")
    with patch("app.web.routes.check_password_pwned", return_value=10):
        response = client.post(
            "/web/account/password",
            data={
                "csrf_token": csrf_token,
                "current_password": current_password,
                "new_password": new_password,
                "confirm_new_password": new_password,
            },
        )
    assert response.status_code == 400
    assert "data breach" in response.text.lower()

    db = TestingSessionLocal()
    try:
        user = db.get(User, user_id)
        assert user is not None
        assert verify_password(current_password, user.password_hash) is True
        assert verify_password(new_password, user.password_hash) is False
    finally:
        db.close()


def test_web_change_password_blocked_when_pwned_service_unavailable(client):
    email = "acct_pwned_down@example.com"
    current_password = "current-password"
    new_password = "new-password"

    _register_and_login_cookie(client, email, current_password)
    csrf_token = _get_csrf_token(client, "/web/account/password")
    with patch(
        "app.web.routes.check_password_pwned",
        side_effect=PwnedServiceUnavailableError,
    ):
        response = client.post(
            "/web/account/password",
            data={
                "csrf_token": csrf_token,
                "current_password": current_password,
                "new_password": new_password,
                "confirm_new_password": new_password,
            },
        )
    assert response.status_code == 503
    assert "unavailable" in response.text.lower()


def test_regenerate_backup_codes_invalid_code_fails(client):
    email = "acct_regen_invalid@example.com"
    password = "password-123"

    token = _register_and_login_cookie(client, email, password)
    user_id = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"}).json()["id"]
    _enable_mfa_for_user(user_id)

    csrf_token = _get_csrf_token(client, "/web/mfa/backup-codes/regenerate")
    response = client.post(
        "/web/mfa/backup-codes/regenerate",
        data={"csrf_token": csrf_token, "code": "000000"},
    )
    assert response.status_code == 401
    assert "invalid code" in response.text.lower()
    assert client.cookies.get("backup_codes_token") is None


def test_regenerate_backup_codes_download_is_one_time(client):
    email = "acct_regen_valid@example.com"
    password = "password-123"

    token = _register_and_login_cookie(client, email, password)
    user_id = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"}).json()["id"]
    secret = _enable_mfa_for_user(user_id)

    csrf_token = _get_csrf_token(client, "/web/mfa/backup-codes/regenerate")
    response = client.post(
        "/web/mfa/backup-codes/regenerate",
        data={"csrf_token": csrf_token, "code": pyotp.TOTP(secret).now()},
    )
    assert response.status_code == 200
    assert "/web/mfa/backup-codes/download" in response.text
    assert client.cookies.get("backup_codes_token") is not None

    download = client.get("/web/mfa/backup-codes/download", follow_redirects=False)
    assert download.status_code == 200
    assert download.headers["content-type"].startswith("text/plain")
    assert "attachment" in download.headers["content-disposition"].lower()
    lines = [line for line in download.text.splitlines() if line.strip()]
    assert len(lines) == 10
    assert client.cookies.get("backup_codes_token") is None

    second_download = client.get("/web/mfa/backup-codes/download", follow_redirects=False)
    assert second_download.status_code == 303
    assert second_download.headers["location"] == "/web/account"


def test_sensitive_web_pages_set_security_headers(client):
    _register_and_login_cookie(client, "acct_headers@example.com", "password-123")
    response = client.get("/web/account")
    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["cache-control"] == "no-store"
