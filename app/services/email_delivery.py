# SMTP email delivery (optional; used by scheduled compromise alerts)."""

from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage

from app.core.config import get_settings


def send_plain_smtp_email(to_addr: str, subject: str, body: str) -> None:
    settings = get_settings()
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = settings.smtp_from
    msg["To"] = to_addr
    msg.set_content(body)

    if settings.smtp_port == 465:
        context = ssl.create_default_context()
        with smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, context=context) as smtp:
            if settings.smtp_user:
                smtp.login(settings.smtp_user, settings.smtp_password)
            smtp.send_message(msg)
        return

    with smtplib.SMTP(settings.smtp_host, settings.smtp_port) as smtp:
        if settings.smtp_use_tls:
            context = ssl.create_default_context()
            smtp.starttls(context=context)
        if settings.smtp_user:
            smtp.login(settings.smtp_user, settings.smtp_password)
        smtp.send_message(msg)


def send_compromise_digest_email(*, to_email: str, compromised_item_count: int) -> None:
    settings = get_settings()
    base = settings.public_base_url.rstrip("/")
    health_path = "/web/account/password-health"
    link = f"{base}{health_path}" if base else health_path
    subject = "YourVault: compromised password(s) detected"
    body = (
        f"Your YourVault password health check found {compromised_item_count} vault "
        "item(s) whose passwords appear in known public data breaches.\n\n"
        "Sign in and open Account → Password Health to review and update them. "
        "This email does not contain any password or vault secret.\n\n"
        f"Open Password Health: {link}\n"
    )
    send_plain_smtp_email(to_email, subject, body)
