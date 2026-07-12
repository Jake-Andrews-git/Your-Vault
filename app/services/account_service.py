from __future__ import annotations

import secrets
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.core.security import hash_password, verify_password
from app.models.mfa_backup_code import MfaBackupCode
from app.models.user import User

_BACKUP_CODE_COUNT = 10


class MfaNotEnabledError(Exception):
    pass


def change_password(
    db: Session,
    user_id: int,
    current_password: str,
    new_password: str,
) -> tuple[bool, str | None]:
    user = db.get(User, user_id)
    if not user:
        return False, "user_not_found"
    if not verify_password(current_password, user.password_hash):
        return False, "invalid_current_password"

    user.password_hash = hash_password(new_password)
    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    return True, None


def regenerate_backup_codes(db: Session, user_id: int) -> list[str]:
    user = db.get(User, user_id)
    if not user:
        raise ValueError("User not found")
    if not user.mfa_enabled:
        raise MfaNotEnabledError("MFA is not enabled")

    db.query(MfaBackupCode).filter(
        MfaBackupCode.user_id == user_id
    ).delete(synchronize_session=False)

    backup_codes: list[str] = []
    for _ in range(_BACKUP_CODE_COUNT):
        code = secrets.token_hex(4).upper()
        backup_codes.append(code)
        db.add(MfaBackupCode(user_id=user_id, code_hash=hash_password(code)))

    db.commit()
    return backup_codes
