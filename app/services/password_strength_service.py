from __future__ import annotations

import string
from collections import Counter
from dataclasses import dataclass, field
from difflib import SequenceMatcher

from sqlalchemy.orm import Session

from app.services import vault_service
from app.services.password_health_service import PASSWORD_BEARING_KINDS, _extract_password
from app.services.pwned_service import PwnedServiceUnavailableError, check_password_pwned

_SIMILARITY_THRESHOLD = 0.85
_MIN_PASSWORD_LENGTH = 8


@dataclass
class PasswordStrengthResult:
    score: int
    label: str
    reasons: list[str] = field(default_factory=list)
    breached: bool = False
    reused: bool = False
    similar: bool = False
    breach_check_unavailable: bool = False


def _classify(score: int) -> str:
    if score < 30:
        return "Weak"
    if score < 60:
        return "Fair"
    if score < 80:
        return "Strong"
    return "Very Strong"


def score_password(password: str) -> PasswordStrengthResult:
    # Score a password using heuristics only (no DB, no HIBP).
    reasons: list[str] = []
    length = len(password)

    score = min(length, 20) * 5
    if length > 20:
        score += min(length - 20, 20) * 2

    has_upper = any(c in string.ascii_uppercase for c in password)
    has_lower = any(c in string.ascii_lowercase for c in password)
    has_digit = any(c in string.digits for c in password)
    has_symbol = any(c in string.punctuation for c in password)

    for present, name in [
        (has_upper, "uppercase"),
        (has_lower, "lowercase"),
        (has_digit, "digit"),
        (has_symbol, "symbol"),
    ]:
        if present:
            score += 10

    if length > 0 and len(set(password)) == 1:
        score -= 30
        reasons.append("All characters are identical")
    elif length >= 4:
        uniqueness = len(set(password)) / length
        if uniqueness < 0.3:
            score -= 25
            reasons.append("Too many repeated characters")
        elif uniqueness < 0.5:
            score -= 15
            reasons.append("Low character variety")

    if length > 0:
        most_common_count = Counter(password).most_common(1)[0][1]
        if most_common_count > length * 0.6:
            score -= 15
            reasons.append("One character dominates the password")

    if password and password == password.lower() and has_lower and not has_digit and not has_symbol:
        score -= 10
        reasons.append("All lowercase with no digits or symbols")

    if length < 8:
        score -= 20
        reasons.append("Password is shorter than 8 characters")

    score = max(0, min(100, score))
    label = _classify(score)

    if length < 8:
        reasons.insert(0, "Too short")
    elif label == "Weak":
        reasons.insert(0, "Increase length and character diversity")

    return PasswordStrengthResult(score=score, label=label, reasons=reasons)


def score_vault_password(
    db: Session, user_id: int, password: str
) -> PasswordStrengthResult:
    # Score a password with vault context: HIBP, reuse, and similarity checks.
    result = score_password(password)

    try:
        breach_count = check_password_pwned(password)
        if breach_count > 0:
            result.breached = True
            result.score -= 30
            result.reasons.append(f"Found in {breach_count} data breach{'es' if breach_count != 1 else ''}")
    except PwnedServiceUnavailableError:
        result.breach_check_unavailable = True
        result.reasons.append("Breach check unavailable")

    items = vault_service.list_items(db=db, user_id=user_id)
    candidates = [item for item in items if item.kind.lower() in PASSWORD_BEARING_KINDS]

    for item in candidates:
        try:
            plaintext = vault_service.decrypt_item(item, user_id=user_id)
        except Exception:
            continue
        existing_pw = _extract_password(plaintext)
        if not existing_pw:
            continue

        if existing_pw == password:
            result.reused = True
            break

    if result.reused:
        result.score -= 20
        result.reasons.append("This password is already used in another vault item")

    if not result.reused:
        for item in candidates:
            try:
                plaintext = vault_service.decrypt_item(item, user_id=user_id)
            except Exception:
                continue
            existing_pw = _extract_password(plaintext)
            if not existing_pw or existing_pw == password:
                continue
            if len(password) < _MIN_PASSWORD_LENGTH or len(existing_pw) < _MIN_PASSWORD_LENGTH:
                continue
            ratio = SequenceMatcher(None, password, existing_pw).ratio()
            if ratio >= _SIMILARITY_THRESHOLD:
                result.similar = True
                break

    if result.similar:
        result.score -= 10
        result.reasons.append("Very similar to another vault password")

    result.score = max(0, min(100, result.score))
    result.label = _classify(result.score)

    return result
