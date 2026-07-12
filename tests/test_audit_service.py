# Tests for tamper-evident audit logging (hash-chained HMAC).

from __future__ import annotations

import pytest

from app.services.audit_service import (
    GENESIS_HASH,
    ChainVerificationResult,
    log_event,
    verify_chain,
    get_user_events,
)
from app.models.audit_log import AuditLogEntry
from tests.conftest import TestingSessionLocal


@pytest.fixture()
def db():
    session = TestingSessionLocal()
    session.query(AuditLogEntry).delete()
    session.commit()
    yield session
    session.rollback()
    session.query(AuditLogEntry).delete()
    session.commit()
    session.close()


class TestLogEvent:
    def test_first_entry_uses_genesis_hash(self, db):
        entry = log_event(db, action="test.first")
        assert entry.previous_hash == GENESIS_HASH
        assert len(entry.entry_hash) == 64
        assert entry.action == "test.first"

    def test_entries_form_chain(self, db):
        e1 = log_event(db, action="step.1")
        e2 = log_event(db, action="step.2")
        e3 = log_event(db, action="step.3")
        assert e2.previous_hash == e1.entry_hash
        assert e3.previous_hash == e2.entry_hash

    def test_optional_fields(self, db):
        entry = log_event(
            db,
            action="vault.create",
            user_id=42,
            detail="id=7 name=GitHub",
            ip_address="10.0.0.1",
        )
        assert entry.user_id == 42
        assert entry.detail == "id=7 name=GitHub"
        assert entry.ip_address == "10.0.0.1"


class TestVerifyChain:
    def test_empty_chain_is_valid(self, db):
        result = verify_chain(db)
        assert result.valid is True
        assert result.total_entries == 0

    def test_intact_chain_passes(self, db):
        for i in range(5):
            log_event(db, action=f"event.{i}", user_id=1)
        result = verify_chain(db, user_id=1)
        assert result.valid is True
        assert result.total_entries == 5

    def test_tampered_entry_detected(self, db):
        log_event(db, action="clean.1", user_id=1)
        e2 = log_event(db, action="clean.2", user_id=1)
        log_event(db, action="clean.3", user_id=1)

        e2.detail = "TAMPERED"
        db.commit()

        result = verify_chain(db, user_id=1)
        assert result.valid is False
        assert result.first_broken_id == e2.id
        assert "HMAC mismatch" in result.message

    def test_deleted_entry_detected(self, db):
        e1 = log_event(db, action="keep.1", user_id=2)
        e2 = log_event(db, action="delete.me", user_id=2)
        e3 = log_event(db, action="keep.3", user_id=2)

        db.delete(e2)
        db.commit()

        result = verify_chain(db, user_id=2)
        assert result.valid is False
        assert result.first_broken_id == e3.id
        assert "previous_hash mismatch" in result.message

    def test_modified_hash_detected(self, db):
        e1 = log_event(db, action="ok.1", user_id=3)
        e1.entry_hash = "a" * 64
        db.commit()

        result = verify_chain(db, user_id=3)
        assert result.valid is False
        assert "HMAC mismatch" in result.message


class TestGetUserEvents:
    def test_returns_user_events_only(self, db):
        log_event(db, action="user1.event", user_id=100)
        log_event(db, action="user2.event", user_id=200)
        log_event(db, action="user1.again", user_id=100)

        events = get_user_events(db, user_id=100)
        assert len(events) == 2
        assert all(e.user_id == 100 for e in events)

    def test_newest_first(self, db):
        log_event(db, action="first", user_id=300)
        log_event(db, action="second", user_id=300)

        events = get_user_events(db, user_id=300)
        assert events[0].action == "second"
        assert events[1].action == "first"

    def test_limit_and_offset(self, db):
        for i in range(10):
            log_event(db, action=f"ev.{i}", user_id=400)

        page = get_user_events(db, user_id=400, limit=3, offset=0)
        assert len(page) == 3
