import pytest
import pyotp

from tests.conftest import TestingSessionLocal, register_and_login


def _setup_mfa(db, user_id):
    from app.services import mfa_service

    secret, _ = mfa_service.begin_mfa_setup(db, user_id)
    totp = pyotp.TOTP(secret)
    codes = mfa_service.confirm_mfa_setup(db, user_id, totp.now())
    assert codes is not None
    return secret, codes


def test_begin_confirm_mfa_enables_mfa(client):
    from app.models.user import User
    from app.services import mfa_service

    token = register_and_login(client, "mfa_enabled@example.com")
    headers = {"Authorization": f"Bearer {token}"}

    me = client.get("/auth/me", headers=headers).json()
    user_id = me["id"]

    db = TestingSessionLocal()
    try:
        secret, prov_uri = mfa_service.begin_mfa_setup(db, user_id)
        assert "YourVault" in prov_uri

        user = db.get(User, user_id)
        assert user.mfa_enabled is False

        totp = pyotp.TOTP(secret)
        current_otp = totp.now()
        codes = mfa_service.confirm_mfa_setup(db, user_id, current_otp)
        assert codes is not None
        assert len(codes) == 10

        db.refresh(user)
        assert user.mfa_enabled is True
    finally:
        db.close()


def test_backup_code_works_once_then_fails(client):
    from app.services import mfa_service

    token = register_and_login(client, "mfa_backup@example.com")
    headers = {"Authorization": f"Bearer {token}"}
    me = client.get("/auth/me", headers=headers).json()
    user_id = me["id"]

    db = TestingSessionLocal()
    try:
        _, codes = _setup_mfa(db, user_id)

        first_code = codes[0]
        assert mfa_service.verify_mfa_challenge(db, user_id, first_code) is True
        assert mfa_service.verify_mfa_challenge(db, user_id, first_code) is False
    finally:
        db.close()


def test_backup_code_accepts_whitespace_and_hyphens(client):
    from app.services import mfa_service

    token = register_and_login(client, "mfa_ws@example.com")
    me = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"}).json()

    db = TestingSessionLocal()
    try:
        _, codes = _setup_mfa(db, me["id"])
        raw = codes[0]
        messy_input = f"  {raw[:4]}-{raw[4:]}  \n"
        assert mfa_service.verify_mfa_challenge(db, me["id"], messy_input) is True
    finally:
        db.close()


def test_totp_verify_accepts_spaces(client):
    from app.services import mfa_service

    token = register_and_login(client, "mfa_totp_ws@example.com")
    me = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"}).json()

    db = TestingSessionLocal()
    try:
        secret, _ = _setup_mfa(db, me["id"])
        otp = pyotp.TOTP(secret).now()
        spaced = f" {otp[:3]} {otp[3:]} "
        assert mfa_service.verify_mfa_challenge(db, me["id"], spaced) is True
    finally:
        db.close()


def test_mfa_setup_page_renders_qr_code(client):
    token = register_and_login(client, "mfa_qr@example.com")
    client.cookies.set("access_token", token)
    resp = client.get("/web/mfa/setup", follow_redirects=False)
    assert resp.status_code == 200
    assert "<svg" in resp.text, "QR SVG should be present on the MFA setup page"
    assert "Can't scan?" in resp.text or "manually" in resp.text.lower()


def test_begin_mfa_setup_rejects_when_already_enabled(client):
    from app.services import mfa_service

    token = register_and_login(client, "mfa_dup@example.com")
    me = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"}).json()

    db = TestingSessionLocal()
    try:
        _setup_mfa(db, me["id"])
        with pytest.raises(mfa_service.MfaAlreadyEnabledError):
            mfa_service.begin_mfa_setup(db, me["id"])
    finally:
        db.close()
