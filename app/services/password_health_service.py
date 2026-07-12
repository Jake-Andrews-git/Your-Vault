from __future__ import annotations

import json
from dataclasses import dataclass, field
from difflib import SequenceMatcher

from sqlalchemy.orm import Session

from app.services import vault_service
from app.services.pwned_service import PwnedServiceUnavailableError, check_password_pwned

PASSWORD_BEARING_KINDS: set[str] = {"password", "login", "credential"}

_SIMILARITY_THRESHOLD = 0.85
_MIN_PASSWORD_LENGTH = 8


@dataclass
class ItemHealthResult:
    item_id: int
    name: str
    kind: str
    compromised: bool | None  # None = unknown (HIBP unavailable)
    breach_count: int | None
    reused: bool
    similar: bool
    risk_level: str  # "high", "medium", "low"
    website_url: str | None = None


@dataclass
class PasswordHealthSummary:
    total_analyzed: int = 0
    compromised_count: int = 0
    reused_count: int = 0
    similar_count: int = 0
    hibp_unavailable: bool = False
    items: list[ItemHealthResult] = field(default_factory=list)


def _extract_password(plaintext: str) -> str | None:
    # Try JSON 'password' key first, then fall back to full plaintext.
    try:
        data = json.loads(plaintext)
        if isinstance(data, dict):
            pw = data.get("password")
            if pw and isinstance(pw, str):
                return pw
    except (json.JSONDecodeError, TypeError, ValueError):
        pass
    return plaintext if plaintext.strip() else None


def _compute_reuse_groups(passwords: dict[int, str]) -> dict[int, bool]:
    # Return mapping of item_id -> reused (True if same password appears in 2+ items).
    pw_to_ids: dict[str, list[int]] = {}
    for item_id, pw in passwords.items():
        pw_to_ids.setdefault(pw, []).append(item_id)

    result: dict[int, bool] = {}
    for pw, ids in pw_to_ids.items():
        is_reused = len(ids) > 1
        for item_id in ids:
            result[item_id] = is_reused
    return result


def _compute_similarity_groups(
    passwords: dict[int, str],
    reuse_flags: dict[int, bool],
) -> dict[int, bool]:
    # Return mapping of item_id -> similar. Skip pairs that share an exact reuse group.
    pw_to_ids: dict[str, list[int]] = {}
    for item_id, pw in passwords.items():
        pw_to_ids.setdefault(pw, []).append(item_id)

    similar: dict[int, bool] = {item_id: False for item_id in passwords}
    unique_pws = list(pw_to_ids.keys())

    for i in range(len(unique_pws)):
        for j in range(i + 1, len(unique_pws)):
            pw_a, pw_b = unique_pws[i], unique_pws[j]
            if pw_a == pw_b:
                continue
            if len(pw_a) < _MIN_PASSWORD_LENGTH or len(pw_b) < _MIN_PASSWORD_LENGTH:
                continue
            ratio = SequenceMatcher(None, pw_a, pw_b).ratio()
            if ratio >= _SIMILARITY_THRESHOLD:
                for item_id in pw_to_ids[pw_a]:
                    similar[item_id] = True
                for item_id in pw_to_ids[pw_b]:
                    similar[item_id] = True

    return similar


def analyze_user_password_health(
    db: Session, user_id: int
) -> PasswordHealthSummary:
    items = vault_service.list_items(db=db, user_id=user_id)
    candidates = [item for item in items if item.kind.lower() in PASSWORD_BEARING_KINDS]

    summary = PasswordHealthSummary(total_analyzed=len(candidates))
    if not candidates:
        return summary

    passwords: dict[int, str] = {}
    for item in candidates:
        try:
            plaintext = vault_service.decrypt_item(item, user_id=user_id)
        except Exception:
            continue
        pw = _extract_password(plaintext)
        if pw:
            passwords[item.id] = pw

    breach_cache: dict[str, int | None] = {}
    hibp_unavailable = False

    for item_id, pw in passwords.items():
        if pw not in breach_cache:
            try:
                breach_cache[pw] = check_password_pwned(pw)
            except PwnedServiceUnavailableError:
                breach_cache[pw] = None
                hibp_unavailable = True

    summary.hibp_unavailable = hibp_unavailable

    reuse_flags = _compute_reuse_groups(passwords)
    similar_flags = _compute_similarity_groups(passwords, reuse_flags)

    for item in candidates:
        if item.id not in passwords:
            continue

        pw = passwords[item.id]
        breach_count = breach_cache.get(pw)
        compromised: bool | None = None
        if breach_count is not None:
            compromised = breach_count > 0
        else:
            compromised = None

        is_reused = reuse_flags.get(item.id, False)
        is_similar = similar_flags.get(item.id, False)

        if compromised is True:
            risk_level = "high"
        elif is_reused or is_similar:
            risk_level = "medium"
        else:
            risk_level = "low"

        result = ItemHealthResult(
            item_id=item.id,
            name=item.name,
            kind=item.kind,
            compromised=compromised,
            breach_count=breach_count if breach_count and breach_count > 0 else None,
            reused=is_reused,
            similar=is_similar,
            risk_level=risk_level,
            website_url=getattr(item, "website_url", None),
        )
        summary.items.append(result)

        if compromised is True:
            summary.compromised_count += 1
        if is_reused:
            summary.reused_count += 1
        if is_similar:
            summary.similar_count += 1

    return summary
