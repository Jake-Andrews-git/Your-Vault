# Tests for password strength service and web endpoints (Iteration 9).

from unittest.mock import patch

from app.services.password_strength_service import score_password, score_vault_password
from app.services.pwned_service import PwnedServiceUnavailableError

from tests.conftest import create_vault_item, register_and_login

# Unit tests: score password


def test_weak_password_scores_lower_than_strong():
    weak = score_password("abc")
    strong = score_password("Xy9#mK2$vR7!pL4w_Qz")
    assert weak.score < strong.score
    assert weak.label == "Weak"


def test_short_password_penalized():
    result = score_password("short")
    assert "shorter than 8" in " ".join(result.reasons).lower() or "Too short" in " ".join(result.reasons)
    assert result.score < 40


def test_diverse_password_scores_higher():
    simple = score_password("aaaaaaaaaaaaaa")
    diverse = score_password("Aa1!Bb2@Cc3#Dd")
    assert diverse.score > simple.score


def test_all_same_char_penalized():
    result = score_password("aaaaaaaaaaaa")
    assert any("identical" in r.lower() for r in result.reasons)


def test_label_thresholds():
    assert score_password("ab").label == "Weak"
    assert score_password("abcdefghij").label in ("Fair", "Strong")
    very_strong = score_password("Xy9#mK2$vR7!pL4w_Qz8")
    assert very_strong.label in ("Strong", "Very Strong")


# Unit tests: score vault password (with mocked HIBP)


@patch("app.services.password_strength_service.check_password_pwned", return_value=100)
def test_breached_password_lowers_score(_mock_pwned, client):
    token = register_and_login(client, "str_breach@test.com")

    from tests.conftest import TestingSessionLocal
    from app.core.security import decode_access_token

    db = TestingSessionLocal()
    try:
        user_id = int(decode_access_token(token)["sub"])
        result = score_vault_password(db, user_id, "SomePassword123!")
    finally:
        db.close()

    assert result.breached is True
    assert result.score < score_password("SomePassword123!").score


@patch("app.services.password_strength_service.check_password_pwned", return_value=0)
def test_reused_vault_password_lowers_score(_mock_pwned, client):
    token = register_and_login(client, "str_reuse@test.com")
    create_vault_item(client, token, "reuse-src", "password", "MyReusedPass99!")

    from tests.conftest import TestingSessionLocal
    from app.core.security import decode_access_token

    db = TestingSessionLocal()
    try:
        user_id = int(decode_access_token(token)["sub"])
        result = score_vault_password(db, user_id, "MyReusedPass99!")
    finally:
        db.close()

    assert result.reused is True
    assert any("already used" in r.lower() for r in result.reasons)


@patch("app.services.password_strength_service.check_password_pwned", return_value=0)
def test_similar_vault_password_lowers_score(_mock_pwned, client):
    token = register_and_login(client, "str_sim@test.com")
    create_vault_item(client, token, "sim-src", "password", "MyStrongPassword1")

    from tests.conftest import TestingSessionLocal
    from app.core.security import decode_access_token

    db = TestingSessionLocal()
    try:
        user_id = int(decode_access_token(token)["sub"])
        result = score_vault_password(db, user_id, "MyStrongPassword2")
    finally:
        db.close()

    assert result.similar is True
    assert any("similar" in r.lower() for r in result.reasons)


@patch(
    "app.services.password_strength_service.check_password_pwned",
    side_effect=PwnedServiceUnavailableError("down"),
)
def test_hibp_unavailable_sets_flag(_mock_pwned, client):
    token = register_and_login(client, "str_hibp@test.com")

    from tests.conftest import TestingSessionLocal
    from app.core.security import decode_access_token

    db = TestingSessionLocal()
    try:
        user_id = int(decode_access_token(token)["sub"])
        result = score_vault_password(db, user_id, "TestPassword123!")
    finally:
        db.close()

    assert result.breach_check_unavailable is True
    assert result.breached is False


# Web endpoint tests


def test_generate_endpoint_works_without_auth(client):
    resp = client.get("/web/api/generate-password", follow_redirects=False)
    assert resp.status_code == 200
    data = resp.json()
    assert "password" in data


def test_score_endpoint_generic_works_without_auth(client):
    client.cookies.set("csrf_token", "testtoken")
    resp = client.post(
        "/web/api/score-password",
        json={"password": "test", "context": "generic"},
        headers={"X-CSRF-Token": "testtoken"},
        follow_redirects=False,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "score" in data
    assert "label" in data


def test_score_endpoint_vault_requires_auth(client):
    client.cookies.set("csrf_token", "testtoken")
    resp = client.post(
        "/web/api/score-password",
        json={"password": "test", "context": "vault"},
        headers={"X-CSRF-Token": "testtoken"},
        follow_redirects=False,
    )
    assert resp.status_code == 401


def test_generate_endpoint_returns_password(client):
    token = register_and_login(client, "gen_ep@test.com")
    client.cookies.set("access_token", token)
    resp = client.get("/web/api/generate-password?length=25")
    assert resp.status_code == 200
    data = resp.json()
    assert "password" in data
    assert len(data["password"]) == 25


def test_generate_endpoint_rejects_bad_config(client):
    token = register_and_login(client, "gen_bad@test.com")
    client.cookies.set("access_token", token)
    resp = client.get("/web/api/generate-password?upper=0&lower=0&digits=0&symbols=0")
    assert resp.status_code == 400


def test_score_endpoint_requires_csrf(client):
    token = register_and_login(client, "score_csrf@test.com")
    client.cookies.set("access_token", token)
    resp = client.post(
        "/web/api/score-password",
        json={"password": "test123", "context": "generic"},
    )
    assert resp.status_code == 403


def test_score_endpoint_returns_result(client):
    token = register_and_login(client, "score_ok@test.com")
    client.cookies.set("access_token", token)
    client.cookies.set("csrf_token", "testtoken")
    resp = client.post(
        "/web/api/score-password",
        json={"password": "Xy9#mK2$vR7!", "context": "generic"},
        headers={"X-CSRF-Token": "testtoken"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "score" in data
    assert "label" in data
    assert data["label"] in ("Weak", "Fair", "Strong", "Very Strong")


def test_long_password_extra_scoring():
    long_pw = "Aa1!" + "x" * 40
    r = score_password(long_pw)
    assert r.score >= score_password("Aa1!short").score


def test_low_character_variety_penalty():
    r = score_password("aaabbbcccddd")
    assert any("variety" in x.lower() or "repeated" in x.lower() for x in r.reasons)


def test_very_low_uniqueness_penalty():
    r = score_password("aaaaaaaabbbb")
    assert any("repeated" in x.lower() or "identical" in x.lower() for x in r.reasons)


def test_dominant_character_penalty():
    r = score_password("aaaaaaaaaab")
    assert any("dominates" in x.lower() for x in r.reasons)


def test_all_lowercase_no_digit_or_symbol_penalty():
    r = score_password("abcdefghi")
    assert any("lowercase" in x.lower() for x in r.reasons)


@patch("app.services.password_strength_service.check_password_pwned", return_value=0)
@patch(
    "app.services.password_strength_service.vault_service.decrypt_item",
    side_effect=RuntimeError("corrupt"),
)
def test_score_vault_ignores_items_that_fail_decrypt(_mock_decrypt, _mock_pwned, client):
    token = register_and_login(client, "decrypt_fail@test.com")
    create_vault_item(client, token, "broken", "password", "ignored")

    from tests.conftest import TestingSessionLocal
    from app.core.security import decode_access_token

    db = TestingSessionLocal()
    try:
        user_id = int(decode_access_token(token)["sub"])
        result = score_vault_password(db, user_id, "FreshPassword99!")
    finally:
        db.close()

    assert result.reused is False


@patch("app.services.password_health_service.check_password_pwned", return_value=42)
def test_password_health_page_has_edit_links(_mock_pwned, client):
    token = register_and_login(client, "editlink@test.com")
    create_vault_item(client, token, "fix-me", "password", "p@ssword123")

    client.cookies.set("access_token", token)
    resp = client.get("/web/account/password-health")
    assert resp.status_code == 200
    assert "from_health=1" in resp.text
    assert "Fix password" in resp.text
