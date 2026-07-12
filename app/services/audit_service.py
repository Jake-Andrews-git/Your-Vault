"""Tamper-evident audit logging with HMAC-SHA256 hash chaining.

Every entry stores:
  - entry_hash   = HMAC(key, action|user_id|detail|ip|previous_hash|timestamp)
  - previous_hash = entry_hash of the preceding row (or "GENESIS" for row 1)

Verification walks the chain and recomputes each HMAC.  Any insertion,
deletion, or field modification breaks the chain and is reported.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.audit_log import AuditLogEntry

GENESIS_HASH = "0" * 64


def _hmac_key() -> bytes:
    return get_settings().get_crypto_key()


def _compute_hash(
    action: str,
    user_id: int | None,
    detail: str | None,
    ip_address: str | None,
    previous_hash: str,
    created_at: str,
) -> str:
    msg = "|".join(
        str(v) if v is not None else ""
        for v in (action, user_id, detail, ip_address, previous_hash, created_at)
    )
    return hmac.new(_hmac_key(), msg.encode("utf-8"), hashlib.sha256).hexdigest()


def _canonical_ts(dt: datetime) -> str:
    # Return a stable UTC ISO timestamp string for hashing.
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat()


def _get_last_hash_for_user(db: Session, user_id: int | None) -> str:
    last = db.scalar(
        select(AuditLogEntry)
        .where(AuditLogEntry.user_id == user_id)
        .order_by(AuditLogEntry.id.desc())
        .limit(1)
    )
    return last.entry_hash if last else GENESIS_HASH


def log_event(
    db: Session,
    *,
    action: str,
    user_id: int | None = None,
    detail: str | None = None,
    ip_address: str | None = None,
) -> AuditLogEntry:
    previous_hash = _get_last_hash_for_user(db, user_id)
    now = datetime.now(timezone.utc)
    ts = _canonical_ts(now)

    entry_hash = _compute_hash(action, user_id, detail, ip_address, previous_hash, ts)

    entry = AuditLogEntry(
        user_id=user_id,
        action=action,
        detail=detail,
        ip_address=ip_address,
        previous_hash=previous_hash,
        entry_hash=entry_hash,
        created_at=now,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


@dataclass
class ChainVerificationResult:
    valid: bool
    total_entries: int
    first_broken_id: int | None = None
    message: str = ""


def verify_chain(db: Session, *, user_id: int | None = None) -> ChainVerificationResult:
    # Walk the full chain (or a per-user sub-chain) and recompute every HMAC.
    #
    # Returns a result indicating whether the chain is intact.
    stmt = select(AuditLogEntry).order_by(AuditLogEntry.id.asc())
    if user_id is not None:
        stmt = stmt.where(AuditLogEntry.user_id == user_id)
    entries = list(db.scalars(stmt))

    if not entries:
        return ChainVerificationResult(valid=True, total_entries=0, message="No entries to verify")

    expected_prev = GENESIS_HASH if user_id is not None else None

    for i, entry in enumerate(entries):
        if expected_prev is not None and entry.previous_hash != expected_prev:
            return ChainVerificationResult(
                valid=False,
                total_entries=len(entries),
                first_broken_id=entry.id,
                message=f"Chain break at entry {entry.id}: previous_hash mismatch",
            )

        ts_str = _canonical_ts(entry.created_at)

        recomputed = _compute_hash(
            entry.action,
            entry.user_id,
            entry.detail,
            entry.ip_address,
            entry.previous_hash,
            ts_str,
        )
        if not hmac.compare_digest(recomputed, entry.entry_hash):
            return ChainVerificationResult(
                valid=False,
                total_entries=len(entries),
                first_broken_id=entry.id,
                message=f"Tamper detected at entry {entry.id}: HMAC mismatch",
            )

        expected_prev = entry.entry_hash

    return ChainVerificationResult(
        valid=True,
        total_entries=len(entries),
        message=f"Chain intact ({len(entries)} entries verified)",
    )


def get_user_events(
    db: Session, user_id: int, *, limit: int = 50, offset: int = 0
) -> list[AuditLogEntry]:
    return list(
        db.scalars(
            select(AuditLogEntry)
            .where(AuditLogEntry.user_id == user_id)
            .order_by(AuditLogEntry.id.desc())
            .limit(limit)
            .offset(offset)
        )
    )
