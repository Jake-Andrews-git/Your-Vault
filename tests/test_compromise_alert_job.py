# Tests for weekly compromise-alert email job.

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from app.core.config import get_settings
from app.core.security import hash_password
from app.models.user import User
from app.services import compromise_alert_job
from app.services.compromise_alert_job import run_compromise_alert_job
from app.services.password_health_service import PasswordHealthSummary
from tests.conftest import TestingSessionLocal


@pytest.fixture(autouse=True)
def _clear_settings_cache_after_each():
    yield
    get_settings.cache_clear()


def test_run_compromise_alert_job_noop_when_disabled():
    run_compromise_alert_job()


def test_run_compromise_alert_job_skip_without_smtp(monkeypatch):
    monkeypatch.setenv("COMPROMISE_ALERT_EMAIL_ENABLED", "true")
    monkeypatch.setenv("SMTP_HOST", "")
    monkeypatch.setenv("SMTP_FROM", "alerts@example.com")
    get_settings.cache_clear()
    run_compromise_alert_job()


def test_run_compromise_alert_job_sends_and_updates_timestamp(monkeypatch):
    monkeypatch.setenv("COMPROMISE_ALERT_EMAIL_ENABLED", "true")
    monkeypatch.setenv("SMTP_HOST", "localhost")
    monkeypatch.setenv("SMTP_FROM", "alerts@example.com")
    monkeypatch.setenv("SMTP_USER", "")
    monkeypatch.setenv("SMTP_PASSWORD", "")
    get_settings.cache_clear()

    suffix = uuid.uuid4().hex[:8]
    email = f"alertme_{suffix}@test.com"

    db = TestingSessionLocal()
    try:
        u = User(email=email, password_hash=hash_password("x"))
        db.add(u)
        db.commit()
        db.refresh(u)
        uid = int(u.id)
    finally:
        db.close()

    def _analyze(db, user_id: int):
        if user_id == uid:
            return PasswordHealthSummary(compromised_count=1)
        return PasswordHealthSummary(compromised_count=0)

    with patch.object(compromise_alert_job, "SessionLocal", TestingSessionLocal), patch(
        "app.services.compromise_alert_job.analyze_user_password_health",
        side_effect=_analyze,
    ), patch("app.services.compromise_alert_job.send_compromise_digest_email") as mock_send:
        run_compromise_alert_job()

    mock_send.assert_called_once()
    assert mock_send.call_args.kwargs["to_email"] == email
    assert mock_send.call_args.kwargs["compromised_item_count"] == 1

    db2 = TestingSessionLocal()
    try:
        row = db2.get(User, uid)
        assert row is not None
        assert row.last_compromise_email_sent_at is not None
    finally:
        db2.close()


def test_run_compromise_alert_job_respects_interval(monkeypatch):
    monkeypatch.setenv("COMPROMISE_ALERT_EMAIL_ENABLED", "true")
    monkeypatch.setenv("SMTP_HOST", "localhost")
    monkeypatch.setenv("SMTP_FROM", "alerts@example.com")
    monkeypatch.setenv("SMTP_USER", "")
    monkeypatch.setenv("SMTP_PASSWORD", "")
    get_settings.cache_clear()

    suffix = uuid.uuid4().hex[:8]
    email = f"interval_{suffix}@test.com"

    db = TestingSessionLocal()
    try:
        u = User(
            email=email,
            password_hash=hash_password("x"),
            last_compromise_email_sent_at=datetime.now(timezone.utc),
        )
        db.add(u)
        db.commit()
        db.refresh(u)
        uid = int(u.id)
    finally:
        db.close()

    def _analyze(db, user_id: int):
        if user_id == uid:
            return PasswordHealthSummary(compromised_count=3)
        return PasswordHealthSummary(compromised_count=0)

    with patch.object(compromise_alert_job, "SessionLocal", TestingSessionLocal), patch(
        "app.services.compromise_alert_job.analyze_user_password_health",
        side_effect=_analyze,
    ), patch("app.services.compromise_alert_job.send_compromise_digest_email") as mock_send:
        run_compromise_alert_job()

    mock_send.assert_not_called()

    db2 = TestingSessionLocal()
    try:
        row = db2.get(User, uid)
        assert row is not None
        row.last_compromise_email_sent_at = datetime.now(timezone.utc) - timedelta(days=10)
        db2.commit()
    finally:
        db2.close()

    with patch.object(compromise_alert_job, "SessionLocal", TestingSessionLocal), patch(
        "app.services.compromise_alert_job.analyze_user_password_health",
        side_effect=_analyze,
    ), patch("app.services.compromise_alert_job.send_compromise_digest_email") as mock_send:
        run_compromise_alert_job()

    mock_send.assert_called_once()
    assert mock_send.call_args.kwargs["to_email"] == email
