# Tests for pwned_service and breach-check integration in registration.
from __future__ import annotations

import hashlib
from unittest.mock import patch, MagicMock

import httpx
import pytest

# SHA1("breached-password") for deterministic testing
_BREACHED_PW = "breached-password"
_BREACHED_SHA1 = hashlib.sha1(_BREACHED_PW.encode()).hexdigest().upper()
_PREFIX = _BREACHED_SHA1[:5]
_SUFFIX = _BREACHED_SHA1[5:]

_SAFE_PW = "x9$Kv!mQ7zWrT#unique"
_SAFE_SHA1 = hashlib.sha1(_SAFE_PW.encode()).hexdigest().upper()
_SAFE_PREFIX = _SAFE_SHA1[:5]
_SAFE_SUFFIX = _SAFE_SHA1[5:]

def _make_range_response(suffix: str, count: int) -> str:
    # Build a realistic range API response containing the target suffix.
    lines = [
        "0000000000000000000000000000000AAAA:3",
        f"{suffix}:{count}",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFBBB:1",
    ]
    return "\r\n".join(lines)

def _mock_httpx_get_found(_url: str, **_kwargs):
    resp = MagicMock(spec=httpx.Response)
    resp.status_code = 200
    resp.text = _make_range_response(_SUFFIX, 42)
    resp.raise_for_status = MagicMock()
    return resp

def _mock_httpx_get_not_found(_url: str, **_kwargs):
    resp = MagicMock(spec=httpx.Response)
    resp.status_code = 200
    resp.text = _make_range_response("0000000000000000000000000000000DEAD", 5)
    resp.raise_for_status = MagicMock()
    return resp

def _mock_httpx_get_timeout(_url: str, **_kwargs):
    raise httpx.TimeoutException("connection timed out")

# Unit tests for pwned_service
def test_check_password_pwned_returns_count():
    from app.services import pwned_service
    pwned_service._CACHE.clear()
    with patch("app.services.pwned_service.httpx.get", side_effect=_mock_httpx_get_found), \
         patch.object(pwned_service, "_RANGE_URL", "https://api.pwnedpasswords.com/range/"), \
         patch("app.services.pwned_service.get_settings") as mock_settings:
        mock_settings.return_value.pwned_passwords_enabled = True
        mock_settings.return_value.pwned_timeout_seconds = 3
        count = pwned_service.check_password_pwned(_BREACHED_PW)
    assert count == 42

def test_check_password_pwned_returns_zero_when_not_found():
    from app.services import pwned_service
    pwned_service._CACHE.clear()
    with patch("app.services.pwned_service.httpx.get", side_effect=_mock_httpx_get_not_found), \
         patch("app.services.pwned_service.get_settings") as mock_settings:
        mock_settings.return_value.pwned_passwords_enabled = True
        mock_settings.return_value.pwned_timeout_seconds = 3
        count = pwned_service.check_password_pwned(_SAFE_PW)
    assert count == 0

def test_check_password_pwned_raises_on_timeout():
    from app.services import pwned_service
    pwned_service._CACHE.clear()
    with patch("app.services.pwned_service.httpx.get", side_effect=_mock_httpx_get_timeout), \
         patch("app.services.pwned_service.get_settings") as mock_settings:
        mock_settings.return_value.pwned_passwords_enabled = True
        mock_settings.return_value.pwned_timeout_seconds = 3
        with pytest.raises(pwned_service.PwnedServiceUnavailableError):
            pwned_service.check_password_pwned(_BREACHED_PW)

def test_check_password_pwned_disabled_returns_zero():
    from app.services import pwned_service
    with patch("app.services.pwned_service.get_settings") as mock_settings:
        mock_settings.return_value.pwned_passwords_enabled = False
        assert pwned_service.check_password_pwned(_BREACHED_PW) == 0

# Integration tests: API register rejects breached passwords
def test_api_register_rejects_breached_password(client):
    with patch("app.api.routes.auth.check_password_pwned", return_value=42):
        resp = client.post("/auth/register", json={"email": "pwned@example.com", "password": _BREACHED_PW})
    assert resp.status_code == 400
    assert "breach" in resp.json()["detail"].lower()

def test_api_register_allows_safe_password(client):
    with patch("app.api.routes.auth.check_password_pwned", return_value=0):
        resp = client.post("/auth/register", json={"email": "safe@example.com", "password": _SAFE_PW})
    assert resp.status_code == 201

def test_api_register_503_when_service_unavailable(client):
    from app.services.pwned_service import PwnedServiceUnavailableError
    with patch("app.api.routes.auth.check_password_pwned", side_effect=PwnedServiceUnavailableError):
        resp = client.post("/auth/register", json={"email": "err@example.com", "password": "whatever"})
    assert resp.status_code == 503
    assert "unavailable" in resp.json()["detail"].lower()
