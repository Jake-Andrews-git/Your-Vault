# Tests for password health analysis (Iteration 8).

from unittest.mock import patch

from app.services.password_health_service import (
    _compute_reuse_groups,
    _compute_similarity_groups,
    _extract_password,
    analyze_user_password_health,
)

from app.services.pwned_service import PwnedServiceUnavailableError

from tests.conftest import create_vault_item, register_and_login


def test_extract_password_json_key():
    assert _extract_password('{"password": "secret123", "user": "mike"}') == "secret123"


def test_extract_password_plain_fallback():
    assert _extract_password("mysecretpassword") == "mysecretpassword"


def test_extract_password_empty():
    assert _extract_password("   ") is None


def test_reuse_detected_for_same_password():
    passwords = {1: "alpha", 2: "alpha", 3: "bravo"}
    flags = _compute_reuse_groups(passwords)
    assert flags[1] is True
    assert flags[2] is True
    assert flags[3] is False


def test_no_reuse_when_all_unique():
    passwords = {1: "aaa", 2: "bbb", 3: "ccc"}
    flags = _compute_reuse_groups(passwords)
    assert all(v is False for v in flags.values())


def test_similarity_detected_for_near_match():
    passwords = {1: "MyStrongPassword1", 2: "MyStrongPassword2"}
    reuse = _compute_reuse_groups(passwords)
    flags = _compute_similarity_groups(passwords, reuse)
    assert flags[1] is True
    assert flags[2] is True


def test_similarity_not_flagged_for_short_passwords():
    passwords = {1: "abc1", 2: "abc2"}
    reuse = _compute_reuse_groups(passwords)
    flags = _compute_similarity_groups(passwords, reuse)
    assert flags[1] is False
    assert flags[2] is False


def test_exact_reuse_not_flagged_as_similar():
    passwords = {1: "SamePassword12345", 2: "SamePassword12345"}
    reuse = _compute_reuse_groups(passwords)
    flags = _compute_similarity_groups(passwords, reuse)
    assert flags[1] is False
    assert flags[2] is False


# Integration tests: analyse_user_password_health


@patch("app.services.password_health_service.check_password_pwned", return_value=0)
def test_reuse_detected_in_analysis(_mock_pwned, client):
    token = register_and_login(client, "reuse@test.com")
    create_vault_item(client, token, "site-a", "password", "reused_pass")
    create_vault_item(client, token, "site-b", "login", "reused_pass")
    create_vault_item(client, token, "site-c", "credential", "unique_pass")

    from tests.conftest import TestingSessionLocal

    db = TestingSessionLocal()
    try:
        from app.core.security import decode_access_token

        user_id = int(decode_access_token(token)["sub"])
        summary = analyze_user_password_health(db, user_id)
    finally:
        db.close()

    assert summary.total_analyzed == 3
    assert summary.reused_count == 2
    reused_names = {i.name for i in summary.items if i.reused}
    assert reused_names == {"site-a", "site-b"}


@patch("app.services.password_health_service.check_password_pwned", return_value=42)
def test_compromised_detected_in_analysis(_mock_pwned, client):
    token = register_and_login(client, "compromised@test.com")
    create_vault_item(client, token, "leaked-site", "password", "p@ssword123")

    from tests.conftest import TestingSessionLocal

    db = TestingSessionLocal()
    try:
        from app.core.security import decode_access_token

        user_id = int(decode_access_token(token)["sub"])
        summary = analyze_user_password_health(db, user_id)
    finally:
        db.close()

    assert summary.compromised_count == 1
    item = summary.items[0]
    assert item.compromised is True
    assert item.breach_count == 42
    assert item.risk_level == "high"


@patch("app.services.password_health_service.check_password_pwned", return_value=0)
def test_safe_password_not_flagged(_mock_pwned, client):
    token = register_and_login(client, "safe@test.com")
    create_vault_item(client, token, "safe-site", "password", "unique_and_safe_pw_99")

    from tests.conftest import TestingSessionLocal

    db = TestingSessionLocal()
    try:
        from app.core.security import decode_access_token

        user_id = int(decode_access_token(token)["sub"])
        summary = analyze_user_password_health(db, user_id)
    finally:
        db.close()

    assert summary.compromised_count == 0
    assert summary.reused_count == 0
    assert summary.similar_count == 0
    item = summary.items[0]
    assert item.risk_level == "low"
    assert item.compromised is False


@patch(
    "app.services.password_health_service.check_password_pwned",
    side_effect=PwnedServiceUnavailableError("down"),
)
def test_hibp_unavailable_sets_flag(_mock_pwned, client):
    token = register_and_login(client, "hibpdown@test.com")
    create_vault_item(client, token, "site-x", "password", "reused123")
    create_vault_item(client, token, "site-y", "password", "reused123")

    from tests.conftest import TestingSessionLocal

    db = TestingSessionLocal()
    try:
        from app.core.security import decode_access_token

        user_id = int(decode_access_token(token)["sub"])
        summary = analyze_user_password_health(db, user_id)
    finally:
        db.close()

    assert summary.hibp_unavailable is True
    assert summary.reused_count == 2
    for item in summary.items:
        assert item.compromised is None


@patch("app.services.password_health_service.check_password_pwned", return_value=0)
def test_non_password_kinds_skipped(_mock_pwned, client):
    token = register_and_login(client, "kinds@test.com")
    create_vault_item(client, token, "my-note", "note", "not a password")
    create_vault_item(client, token, "my-key", "ssh_key", "not a password either")

    from tests.conftest import TestingSessionLocal

    db = TestingSessionLocal()
    try:
        from app.core.security import decode_access_token

        user_id = int(decode_access_token(token)["sub"])
        summary = analyze_user_password_health(db, user_id)
    finally:
        db.close()

    assert summary.total_analyzed == 0
    assert summary.items == []



# Web route tests


def test_password_health_requires_auth(client):
    resp = client.get("/web/account/password-health", follow_redirects=False)
    assert resp.status_code == 303
    assert "/web/login" in resp.headers["location"]


@patch("app.services.password_health_service.check_password_pwned", return_value=0)
def test_password_health_page_no_plaintext(_mock_pwned, client):
    # Dashboard HTML must never contain the actual password plaintext.
    token = register_and_login(client, "noshow@test.com")
    secret_pw = "TopSecret_X8#v!z"
    create_vault_item(client, token, "hidden-pw-site", "password", secret_pw)

    client.cookies.set("access_token", token)
    resp = client.get("/web/account/password-health")
    assert resp.status_code == 200
    assert secret_pw not in resp.text
    assert "hidden-pw-site" in resp.text


@patch(
    "app.services.password_health_service.check_password_pwned",
    side_effect=PwnedServiceUnavailableError("down"),
)
def test_password_health_page_shows_hibp_warning(_mock_pwned, client):
    token = register_and_login(client, "warn@test.com")
    create_vault_item(client, token, "warn-site", "password", "somepass")

    client.cookies.set("access_token", token)
    resp = client.get("/web/account/password-health")
    assert resp.status_code == 200
    assert "Compromise status unavailable" in resp.text


@patch("app.services.password_health_service.check_password_pwned", return_value=0)
def test_similar_passwords_increase_similar_count(_mock_pwned, client):
    token = register_and_login(client, "simhealth@test.com")
    create_vault_item(client, token, "s1", "password", "MyStrongPassword1")
    create_vault_item(client, token, "s2", "login", "MyStrongPassword2")

    from tests.conftest import TestingSessionLocal
    from app.core.security import decode_access_token

    db = TestingSessionLocal()
    try:
        user_id = int(decode_access_token(token)["sub"])
        summary = analyze_user_password_health(db, user_id)
    finally:
        db.close()

    assert summary.similar_count == 2
    assert all(i.similar for i in summary.items)


@patch("app.services.password_health_service.check_password_pwned", return_value=0)
def test_decrypt_failure_skips_item_in_analysis(_mock_pwned, client):
    token = register_and_login(client, "badcrypt@test.com")
    create_vault_item(client, token, "good", "password", "okpass12345")
    bad_resp = create_vault_item(client, token, "bad", "password", "willcorrupt")
    item_id = bad_resp.json()["id"]

    from tests.conftest import TestingSessionLocal
    from app.core.security import decode_access_token
    from app.models.vault_item import VaultItem

    db = TestingSessionLocal()
    try:
        row = db.get(VaultItem, item_id)
        assert row is not None
        row.nonce_b64 = "dGVzdG5vbmNlMTI="  # 12 chars when decoded? base64 decode len
        row.ciphertext_b64 = "dGVzdGNpcGhlcnRleHQ="
        db.commit()
        user_id = int(decode_access_token(token)["sub"])
        summary = analyze_user_password_health(db, user_id)
    finally:
        db.close()

    assert summary.total_analyzed == 2
    assert len(summary.items) == 1
    assert summary.items[0].name == "good"


@patch("app.services.password_health_service.check_password_pwned", return_value=0)
def test_blank_extractable_password_skipped(_mock_pwned, client):
    token = register_and_login(client, "blankpw@test.com")
    create_vault_item(client, token, "spaces-only", "password", "     ")

    from tests.conftest import TestingSessionLocal
    from app.core.security import decode_access_token

    db = TestingSessionLocal()
    try:
        user_id = int(decode_access_token(token)["sub"])
        summary = analyze_user_password_health(db, user_id)
    finally:
        db.close()

    assert summary.total_analyzed == 1
    assert summary.items == []
