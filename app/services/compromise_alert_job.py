# Weekly (configurable) email digest when vault passwords are known compromised (HIBP).

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.session import SessionLocal
from app.models.user import User
from app.services.email_delivery import send_compromise_digest_email
from app.services.password_health_service import analyze_user_password_health

logger = logging.getLogger(__name__)


def _as_utc_aware(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def run_compromise_alert_job() -> None:
    # Scan all users; email those with known compromised vault passwords if due per interval.
    settings = get_settings()
    if not settings.compromise_alert_email_enabled:
        return
    if not settings.smtp_host.strip() or not settings.smtp_from.strip():
        logger.warning(
            "COMPROMISE_ALERT_EMAIL_ENABLED is true but SMTP_HOST or SMTP_FROM is empty; skipping job"
        )
        return

    db: Session = SessionLocal()
    try:
        users = list(db.scalars(select(User)))
        now = datetime.now(timezone.utc)
        min_gap = timedelta(days=max(1, settings.compromise_alert_interval_days))

        for user in users:
            last = user.last_compromise_email_sent_at
            if last is not None:
                if now - _as_utc_aware(last) < min_gap:
                    continue

            summary = analyze_user_password_health(db, int(user.id))
            if summary.compromised_count <= 0:
                continue

            try:
                send_compromise_digest_email(
                    to_email=user.email,
                    compromised_item_count=summary.compromised_count,
                )
            except Exception:
                logger.exception("Failed to send compromise alert email to %s", user.email)
                continue

            user.last_compromise_email_sent_at = now
            db.commit()
    finally:
        db.close()


async def run_compromise_alert_loop() -> None:
    # Background loop: optional initial delay, then run job and sleep for the interval (in seconds).
    settings = get_settings()
    initial = max(0, settings.compromise_alert_initial_delay_seconds)
    interval_sec = max(3600, settings.compromise_alert_interval_days * 24 * 3600)

    await asyncio.sleep(initial)
    while True:
        try:
            await asyncio.to_thread(run_compromise_alert_job)
        except Exception:
            logger.exception("Compromise alert job iteration failed")
        await asyncio.sleep(interval_sec)
