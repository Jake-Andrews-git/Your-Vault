import base64
import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

_test_key = base64.b64encode(b"\x00" * 32).decode("utf-8")
os.environ["DATABASE_URL"] = "sqlite+pysqlite:///:memory:"
os.environ["JWT_SECRET_KEY"] = "test-secret"
os.environ["JWT_ALGORITHM"] = "HS256"
os.environ["ACCESS_TOKEN_EXPIRE_MINUTES"] = "30"
os.environ["CRYPTO_KEY_B64"] = _test_key
os.environ["PWNED_PASSWORDS_ENABLED"] = "false"
os.environ["COOKIE_SECURE"] = "false"
# Isolate from developer .env: compromise job uses SessionLocal (separate :memory:
# engine); if alerts + SMTP are enabled it queries before tests that patch SessionLocal.
os.environ["COMPROMISE_ALERT_EMAIL_ENABLED"] = "false"

from app.core.config import get_settings
from app.db.base import Base
from app.db.session import get_db
from app.main import app
# from app.models import mfa_backup_code, vault_item

get_settings.cache_clear()

engine = create_engine(
    os.environ["DATABASE_URL"],
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False, class_=Session)
Base.metadata.create_all(bind=engine)


def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = override_get_db


@pytest.fixture()
def client() -> TestClient:
    return TestClient(app)


def register_and_login(client: TestClient, email: str, password: str = "testpass1") -> str:
    # Register a user and return a JWT access token (shared by integration tests).
    client.post("/auth/register", json={"email": email, "password": password})
    resp = client.post("/auth/login", data={"username": email, "password": password})
    return resp.json()["access_token"]


def auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def create_vault_item(client: TestClient, token: str, name: str, kind: str, plaintext: str):
    return client.post(
        "/vault/items",
        json={"name": name, "kind": kind, "plaintext": plaintext},
        headers=auth_header(token),
    )
