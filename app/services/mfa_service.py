from __future__ import annotations

import re
import secrets
from datetime import datetime, timezone

import pyotp
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import decrypt_aead, encrypt_aead, hash_password, verify_password
from app.models.mfa_backup_code import MfaBackupCode
from app.models.user import User


def _normalize_totp(raw: str) -> str:
    return re.sub(r"\D", "", raw)


def _normalize_backup_code(raw: str) -> str:
    return re.sub(r"[^0-9a-fA-F]", "", raw).upper()


class MfaAlreadyEnabledError(Exception):
    pass


def begin_mfa_setup(db: Session, user_id: int) -> tuple[str, str]:
    # Return (secret_base32, provisioning_uri). Stores encrypted secret but keeps mfa_enabled=False.
    user = db.get(User, user_id)
    if not user:
        raise ValueError("User not found")
    if user.mfa_enabled:
        raise MfaAlreadyEnabledError("MFA already enabled")

    secret = pyotp.random_base32()
    aad = f"user:{user_id}".encode("utf-8")
    nonce_b64, ciphertext_b64 = encrypt_aead(secret.encode("utf-8"), aad)

    user.mfa_nonce_b64 = nonce_b64
    user.mfa_ciphertext_b64 = ciphertext_b64
    user.mfa_enabled = False
    db.commit()
    db.refresh(user)

    totp = pyotp.TOTP(secret)
    provisioning_uri = totp.provisioning_uri(name=user.email, issuer_name="YourVault")
    return secret, provisioning_uri


def confirm_mfa_setup(db: Session, user_id: int, otp: str) -> list[str] | None:
    # Verify OTP, enable MFA, generate backup codes. Returns plaintext codes or None on bad OTP.
    user = db.get(User, user_id)
    if not user or not user.mfa_nonce_b64 or not user.mfa_ciphertext_b64:
        return None
    if user.mfa_enabled:
        return None

    aad = f"user:{user_id}".encode("utf-8")
    try:
        secret_bytes = decrypt_aead(user.mfa_nonce_b64, user.mfa_ciphertext_b64, aad)
    except Exception:
        return None

    secret = secret_bytes.decode("utf-8")
    totp = pyotp.TOTP(secret)
    if not totp.verify(_normalize_totp(otp)):
        return None

    user.mfa_enabled = True

    db.query(MfaBackupCode).filter(
        MfaBackupCode.user_id == user_id
    ).delete(synchronize_session=False)

    backup_codes: list[str] = []
    for _ in range(10):
        code = secrets.token_hex(4).upper()
        backup_codes.append(code)
        db.add(MfaBackupCode(user_id=user_id, code_hash=hash_password(code)))

    db.commit()
    return backup_codes


def verify_mfa_challenge(db: Session, user_id: int, code: str) -> bool:
    # Accept TOTP or unused backup code.
    user = db.get(User, user_id)
    if not user or not user.mfa_enabled:
        return False

    totp_digits = _normalize_totp(code)

    if user.mfa_nonce_b64 and user.mfa_ciphertext_b64:
        aad = f"user:{user_id}".encode("utf-8")
        try:
            secret = decrypt_aead(user.mfa_nonce_b64, user.mfa_ciphertext_b64, aad).decode("utf-8")
            if pyotp.TOTP(secret).verify(totp_digits):
                return True
        except Exception:
            pass

    normalized_backup = _normalize_backup_code(code)
    unused_codes = list(
        db.scalars(
            select(MfaBackupCode).where(
                MfaBackupCode.user_id == user_id, MfaBackupCode.used_at.is_(None)
            )
        )
    )
    for bc in unused_codes:
        if verify_password(normalized_backup, bc.code_hash):
            bc.used_at = datetime.now(timezone.utc)
            db.commit()
            return True

    return False


def disable_mfa(db: Session, user_id: int, code: str) -> bool:
    # Disable MFA if valid code provided.
    if not verify_mfa_challenge(db, user_id, code):
        return False

    user = db.get(User, user_id)
    if not user:
        return False

    user.mfa_enabled = False
    user.mfa_nonce_b64 = None
    user.mfa_ciphertext_b64 = None
    db.query(MfaBackupCode).filter(MfaBackupCode.user_id == user_id).delete()
    db.commit()
    return True
