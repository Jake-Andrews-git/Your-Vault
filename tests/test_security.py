from datetime import datetime, timedelta, timezone

import jwt
import pytest
from cryptography.exceptions import InvalidTag

from app.core.config import get_settings
from app.core.security import (
    create_access_token,
    create_backup_codes_token,
    create_mfa_pending_token,
    decode_access_token,
    decode_backup_codes_token,
    decode_mfa_pending_token,
    decrypt_aead,
    encrypt_aead,
    hash_password,
    verify_password,
)


def test_password_hash_and_verify():
    password = "s3cret"
    hashed = hash_password(password)
    assert verify_password(password, hashed) is True
    assert verify_password("wrong", hashed) is False


def test_aead_roundtrip():
    plaintext = b"vault-secret"
    nonce_b64, ciphertext_b64 = encrypt_aead(plaintext)
    assert decrypt_aead(nonce_b64, ciphertext_b64) == plaintext


def test_aead_aad_mismatch_fails():
    plaintext = b"vault-secret"
    nonce_b64, ciphertext_b64 = encrypt_aead(plaintext, associated_data=b"user:1")
    with pytest.raises(InvalidTag):
        decrypt_aead(nonce_b64, ciphertext_b64, associated_data=b"user:2")


def test_jwt_claims():
    token = create_access_token(123)
    payload = decode_access_token(token)
    assert payload["sub"] == "123"
    assert payload.get("typ") == "access"
    assert "iat" in payload and "exp" in payload


def test_mfa_pending_token_roundtrip():
    token = create_mfa_pending_token(42)
    payload = decode_mfa_pending_token(token)
    assert payload["sub"] == "42"
    assert payload["typ"] == "mfa_pending"


def test_decode_mfa_pending_rejects_access_token():
    token = create_access_token(42)
    with pytest.raises(ValueError, match="Not an MFA pending token"):
        decode_mfa_pending_token(token)


def test_decode_access_rejects_mfa_pending_token():
    token = create_mfa_pending_token(42)
    with pytest.raises(ValueError, match="Token is not an access token"):
        decode_access_token(token)


def test_backup_codes_token_roundtrip():
    codes = ["AAAA1111", "BBBB2222"]
    token = create_backup_codes_token(7, codes)
    payload = decode_backup_codes_token(token)
    assert payload["sub"] == "7"
    assert payload["typ"] == "backup_codes"
    assert payload["codes"] == codes


def test_decode_backup_codes_rejects_access_token():
    token = create_access_token(7)
    with pytest.raises(ValueError, match="Not a backup codes token"):
        decode_backup_codes_token(token)


def test_decode_access_token_rejects_wrong_algorithm():
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": "99",
        "typ": "access",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=30)).timestamp()),
    }
    bad = jwt.encode(payload, settings.jwt_secret_key, algorithm="HS512")
    with pytest.raises(ValueError, match="Invalid JWT algorithm"):
        decode_access_token(bad)


def test_decode_mfa_pending_rejects_wrong_algorithm():
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": "1",
        "typ": "mfa_pending",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=5)).timestamp()),
    }
    bad = jwt.encode(payload, settings.jwt_secret_key, algorithm="HS512")
    with pytest.raises(ValueError, match="Invalid JWT algorithm"):
        decode_mfa_pending_token(bad)


def test_decode_backup_codes_rejects_wrong_algorithm():
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": "1",
        "typ": "backup_codes",
        "codes": ["ABCD1234"],
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=5)).timestamp()),
    }
    bad = jwt.encode(payload, settings.jwt_secret_key, algorithm="HS512")
    with pytest.raises(ValueError, match="Invalid JWT algorithm"):
        decode_backup_codes_token(bad)


def test_decode_backup_codes_rejects_invalid_codes_payload():
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": "1",
        "typ": "backup_codes",
        "codes": "not-a-list",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=5)).timestamp()),
    }
    token = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    with pytest.raises(ValueError, match="Invalid backup codes token payload"):
        decode_backup_codes_token(token)