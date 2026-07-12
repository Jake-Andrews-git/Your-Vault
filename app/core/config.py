from __future__ import annotations

import base64
import binascii
from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    database_url: str = Field(..., validation_alias="DATABASE_URL")
    jwt_secret_key: str = Field(..., validation_alias="JWT_SECRET_KEY")
    jwt_algorithm: str = Field("HS256", validation_alias="JWT_ALGORITHM")
    access_token_expire_minutes: int = Field(30, validation_alias="ACCESS_TOKEN_EXPIRE_MINUTES")
    crypto_key_b64: str = Field(..., validation_alias="CRYPTO_KEY_B64")
    cookie_secure: bool = Field(True, validation_alias="COOKIE_SECURE")
    pwned_passwords_enabled: bool = Field(True, validation_alias="PWNED_PASSWORDS_ENABLED")
    pwned_timeout_seconds: int = Field(3, validation_alias="PWNED_TIMEOUT_SECONDS")

    public_base_url: str = Field("", validation_alias="PUBLIC_BASE_URL")

    compromise_alert_email_enabled: bool = Field(
        True, validation_alias="COMPROMISE_ALERT_EMAIL_ENABLED"
    )
    compromise_alert_interval_days: int = Field(7, validation_alias="COMPROMISE_ALERT_INTERVAL_DAYS")
    compromise_alert_initial_delay_seconds: int = Field(
        120, validation_alias="COMPROMISE_ALERT_INITIAL_DELAY_SECONDS"
    )

    smtp_host: str = Field("", validation_alias="SMTP_HOST")
    smtp_port: int = Field(587, validation_alias="SMTP_PORT")
    smtp_user: str = Field("", validation_alias="SMTP_USER")
    smtp_password: str = Field("", validation_alias="SMTP_PASSWORD")
    smtp_from: str = Field("", validation_alias="SMTP_FROM")
    smtp_use_tls: bool = Field(True, validation_alias="SMTP_USE_TLS")

    def get_crypto_key(self) -> bytes:
        try:
            raw = base64.b64decode(self.crypto_key_b64, validate=True)
        except binascii.Error as exc:
            raise ValueError("CRYPTO_KEY_B64 is not valid base64") from exc
        if len(raw) != 32:
            raise ValueError("CRYPTO_KEY_B64 must decode to 32 bytes")
        return raw


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
