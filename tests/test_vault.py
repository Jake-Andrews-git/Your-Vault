import json
import uuid


def _register_user(client, email: str, password: str) -> None:
    response = client.post("/auth/register", json={"email": email, "password": password})
    assert response.status_code == 201

def _login_user(client, email: str, password: str) -> str:
    response = client.post("/auth/login", data={"username": email, "password": password})
    assert response.status_code == 200
    return response.json()["access_token"]

def _create_item(client, headers, name: str, kind: str, plaintext: str, **kwargs) -> int:
    payload = {"name": name, "kind": kind, "plaintext": plaintext, **kwargs}
    response = client.post("/vault/items", json=payload, headers=headers)
    assert response.status_code == 201
    return response.json()["id"]

def _setup_user(client):
    suffix = uuid.uuid4().hex[:8]
    email = f"user_{suffix}@example.com"
    password = "password123"
    _register_user(client, email, password)
    token = _login_user(client, email, password)
    return {"Authorization": f"Bearer {token}"}, suffix

def test_vault_item_roundtrip_and_access_control(client):
    suffix = uuid.uuid4().hex[:8]
    user_a_email = f"user_a_{suffix}@example.com"
    user_b_email = f"user_b_{suffix}@example.com"
    password = "password123"
    _register_user(client, user_a_email, password)
    _register_user(client, user_b_email, password)
    token_a = _login_user(client, user_a_email, password)
    token_b = _login_user(client, user_b_email, password)
    headers_a = {"Authorization": f"Bearer {token_a}"}
    headers_b = {"Authorization": f"Bearer {token_b}"}
    name = f"item-{suffix}"
    payload = {"name": name, "kind": "note", "plaintext": "my secret"}
    create_response = client.post("/vault/items", json=payload, headers=headers_a)
    assert create_response.status_code == 201
    created = create_response.json()
    item_id = created["id"]
    assert created["name"] == name
    list_response = client.get("/vault/items", headers=headers_a)
    assert list_response.status_code == 200
    items = list_response.json()
    assert any(item["name"] == name for item in items)
    get_response = client.get(f"/vault/items/{item_id}", headers=headers_a)
    assert get_response.status_code == 200
    retrieved = get_response.json()
    assert retrieved["plaintext"] == payload["plaintext"]
    other_get_response = client.get(f"/vault/items/{item_id}", headers=headers_b)
    assert other_get_response.status_code == 404
    other_delete_response = client.delete(f"/vault/items/{item_id}", headers=headers_b)
    assert other_delete_response.status_code == 404

def test_update_plaintext_roundtrip_and_cross_user(client):
    suffix = uuid.uuid4().hex[:8]
    user_a_email = f"user_a_update_{suffix}@example.com"
    user_b_email = f"user_b_update_{suffix}@example.com"
    password = "password123"
    _register_user(client, user_a_email, password)
    _register_user(client, user_b_email, password)
    token_a = _login_user(client, user_a_email, password)
    token_b = _login_user(client, user_b_email, password)
    headers_a = {"Authorization": f"Bearer {token_a}"}
    headers_b = {"Authorization": f"Bearer {token_b}"}
    item_id = _create_item(client, headers_a, f"item-{suffix}", "note", "secret-a")
    update_response = client.put(
        f"/vault/items/{item_id}",
        json={"plaintext": "secret-b"},
        headers=headers_a,
    )
    assert update_response.status_code == 200
    assert update_response.json()["plaintext"] == "secret-b"
    get_response = client.get(f"/vault/items/{item_id}", headers=headers_a)
    assert get_response.status_code == 200
    assert get_response.json()["plaintext"] == "secret-b"
    other_update_response = client.put(
        f"/vault/items/{item_id}",
        json={"plaintext": "hijack"},
        headers=headers_b,
    )
    assert other_update_response.status_code == 404
    other_patch_response = client.patch(
        f"/vault/items/{item_id}",
        json={"name": f"renamed-{suffix}"},
        headers=headers_b,
    )
    assert other_patch_response.status_code == 404

def test_patch_rename_conflict_and_filtering(client):
    suffix = uuid.uuid4().hex[:8]
    user_email = f"user_patch_{suffix}@example.com"
    password = "password123"
    _register_user(client, user_email, password)
    token = _login_user(client, user_email, password)
    headers = {"Authorization": f"Bearer {token}"}
    _create_item(client, headers, f"one-{suffix}", "note", "secret-one")
    two_id = _create_item(client, headers, f"two-{suffix}", "note", "secret-two")
    _create_item(client, headers, f"Demo-{suffix}", "ssh_key", "secret-three")
    patch_response = client.patch(
        f"/vault/items/{two_id}",
        json={"name": f"renamed-{suffix}", "kind": "password"},
        headers=headers,
    )
    assert patch_response.status_code == 200
    assert patch_response.json()["name"] == f"renamed-{suffix}"
    assert patch_response.json()["kind"] == "password"
    conflict_response = client.patch(
        f"/vault/items/{two_id}",
        json={"name": f"one-{suffix}"},
        headers=headers,
    )
    assert conflict_response.status_code == 409
    list_kind_response = client.get("/vault/items?kind=note", headers=headers)
    assert list_kind_response.status_code == 200
    items_kind = list_kind_response.json()
    assert all(item["kind"] == "note" for item in items_kind)
    assert all("plaintext" not in item for item in items_kind)
    list_q_response = client.get("/vault/items?q=dem", headers=headers)
    assert list_q_response.status_code == 200
    items_q = list_q_response.json()
    assert any("demo" in item["name"].lower() for item in items_q)

# Iteration 11 — website/login metadata
def test_create_item_with_website_and_login(client):
    headers, suffix = _setup_user(client)
    resp = client.post(
        "/vault/items",
        json={
            "name": f"github-{suffix}",
            "kind": "login",
            "plaintext": "s3cret",
            "website_url": "https://github.com",
            "login_username": "octocat",
        },
        headers=headers,
    )
    assert resp.status_code == 201
    created = resp.json()
    assert created["website_url"] == "https://github.com"
    assert created["login_username"] == "octocat"
    get_resp = client.get(f"/vault/items/{created['id']}", headers=headers)
    assert get_resp.status_code == 200
    data = get_resp.json()
    assert data["website_url"] == "https://github.com"
    assert data["login_username"] == "octocat"

def test_patch_website_and_login(client):
    headers, suffix = _setup_user(client)
    item_id = _create_item(client, headers, f"item-{suffix}", "password", "pw123")
    patch_resp = client.patch(
        f"/vault/items/{item_id}",
        json={"website_url": "https://example.org", "login_username": "alice"},
        headers=headers,
    )
    assert patch_resp.status_code == 200
    data = patch_resp.json()
    assert data["website_url"] == "https://example.org"
    assert data["login_username"] == "alice"

def test_website_url_validation_rejects_invalid(client):
    headers, suffix = _setup_user(client)
    for bad_url in ["ftp://foo.com", "not-a-url", "://missing-scheme"]:
        resp = client.post(
            "/vault/items",
            json={
                "name": f"bad-{suffix}-{bad_url[:4]}",
                "kind": "login",
                "plaintext": "x",
                "website_url": bad_url,
            },
            headers=headers,
        )
        assert resp.status_code == 422, f"Expected 422 for website_url={bad_url!r}, got {resp.status_code}"

def test_website_url_whitespace_trimmed(client):
    headers, suffix = _setup_user(client)
    resp = client.post(
        "/vault/items",
        json={
            "name": f"trim-{suffix}",
            "kind": "login",
            "plaintext": "x",
            "website_url": "  https://trimmed.com  ",
            "login_username": "  alice  ",
        },
        headers=headers,
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["website_url"] == "https://trimmed.com"
    assert data["login_username"] == "alice"


# Iteration 11 — favourites
def test_toggle_favorite(client):
    headers, suffix = _setup_user(client)
    item_id = _create_item(client, headers, f"fav-{suffix}", "password", "pw")

    get_resp = client.get(f"/vault/items/{item_id}", headers=headers)
    assert get_resp.json()["is_favorite"] is False

    toggle1 = client.post(f"/vault/items/{item_id}/favorite", headers=headers)
    assert toggle1.status_code == 200
    assert toggle1.json()["is_favorite"] is True

    toggle2 = client.post(f"/vault/items/{item_id}/favorite", headers=headers)
    assert toggle2.status_code == 200
    assert toggle2.json()["is_favorite"] is False

def test_list_favorite_filter(client):
    headers, suffix = _setup_user(client)
    fav_id = _create_item(client, headers, f"fav-{suffix}", "password", "pw1")
    _create_item(client, headers, f"nonfav-{suffix}", "password", "pw2")
    client.post(f"/vault/items/{fav_id}/favorite", headers=headers)
    filtered = client.get("/vault/items?favorite=true", headers=headers)
    assert filtered.status_code == 200
    items = filtered.json()
    assert len(items) == 1
    assert items[0]["id"] == fav_id
    assert items[0]["is_favorite"] is True

def test_list_favorites_ordered_first(client):
    headers, suffix = _setup_user(client)
    _create_item(client, headers, f"a-{suffix}", "password", "pw1")
    second_id = _create_item(client, headers, f"b-{suffix}", "password", "pw2")
    client.post(f"/vault/items/{second_id}/favorite", headers=headers)
    all_items = client.get("/vault/items", headers=headers)
    assert all_items.status_code == 200
    items = all_items.json()
    assert items[0]["id"] == second_id, "Favourite item should appear first"


# Iteration 11 — notes excluded from password health
def test_note_kind_excluded_from_health(client):
    headers, suffix = _setup_user(client)
    _create_item(client, headers, f"note-{suffix}", "note", "my secret note")
    _create_item(client, headers, f"pw-{suffix}", "password", "mypassword")
    from tests.conftest import TestingSessionLocal
    from app.services import password_health_service
    from app.services.auth_service import get_user_by_email
    db = TestingSessionLocal()
    try:
        user = get_user_by_email(db, f"user_{suffix}@example.com")
        summary = password_health_service.analyze_user_password_health(db, int(user.id))
        for item in summary.items:
            assert item.kind != "note", "note items must not appear in health analysis"
    finally:
        db.close()

# Iteration 11 — metadata column precedence over JSON
def test_metadata_column_precedence_over_json(client):
    headers, suffix = _setup_user(client)
    plaintext_json = json.dumps({
        "password": "s3cret",
        "url": "https://json-url.com",
        "username": "json-user",
    })
    resp = client.post(
        "/vault/items",
        json={
            "name": f"prec-{suffix}",
            "kind": "login",
            "plaintext": plaintext_json,
            "website_url": "https://model-url.com",
            "login_username": "model-user",
        },
        headers=headers,
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["website_url"] == "https://model-url.com"
    assert data["login_username"] == "model-user"

    get_resp = client.get(f"/vault/items/{data['id']}", headers=headers)
    get_data = get_resp.json()
    assert get_data["website_url"] == "https://model-url.com"
    assert get_data["login_username"] == "model-user"

# Vault view: secret not embedded in HTML (lazy JSON endpoint)
def _login_cookie(client, email: str, password: str) -> None:
    token = _login_user(client, email, password)
    client.cookies.set("access_token", token)

def test_vault_view_html_does_not_contain_secret_plaintext(client):
    suffix = uuid.uuid4().hex[:8]
    email = f"webview_{suffix}@example.com"
    password = "password123"
    _register_user(client, email, password)
    token = _login_user(client, email, password)
    headers = {"Authorization": f"Bearer {token}"}
    secret = f"UNIQUE_VAULT_SECRET_{suffix}_X9z!"
    item_id = _create_item(client, headers, f"item-{suffix}", "password", secret)
    client.cookies.clear()
    _login_cookie(client, email, password)
    page = client.get(f"/web/vault/{item_id}")
    assert page.status_code == 200
    assert secret not in page.text
    assert "data-secret-url" in page.text

def test_vault_secret_json_requires_auth(client):
    suffix = uuid.uuid4().hex[:8]
    email = f"secjson_{suffix}@example.com"
    password = "password123"
    _register_user(client, email, password)
    token = _login_user(client, email, password)
    headers = {"Authorization": f"Bearer {token}"}
    item_id = _create_item(client, headers, f"i-{suffix}", "password", "pw")
    client.cookies.clear()
    r = client.get(f"/web/vault/{item_id}/secret")
    assert r.status_code == 401

def test_vault_secret_json_returns_plaintext_with_session(client):
    suffix = uuid.uuid4().hex[:8]
    email = f"secok_{suffix}@example.com"
    password = "password123"
    _register_user(client, email, password)
    token = _login_user(client, email, password)
    headers = {"Authorization": f"Bearer {token}"}
    secret = f"JSON_SECRET_{suffix}"
    item_id = _create_item(client, headers, f"i-{suffix}", "password", secret)
    client.cookies.clear()
    _login_cookie(client, email, password)
    r = client.get(f"/web/vault/{item_id}/secret")
    assert r.status_code == 200
    assert r.json()["plaintext"] == secret


def test_create_duplicate_name_returns_409(client):
    headers, suffix = _setup_user(client)
    name = f"dup-{suffix}"
    _create_item(client, headers, name, "password", "a")
    dup = client.post(
        "/vault/items",
        json={"name": name, "kind": "password", "plaintext": "b"},
        headers=headers,
    )
    assert dup.status_code == 409


def test_get_item_corrupt_ciphertext_returns_404(client):
    from tests.conftest import TestingSessionLocal
    from app.models.vault_item import VaultItem

    headers, suffix = _setup_user(client)
    item_id = _create_item(client, headers, f"corrupt-{suffix}", "password", "secret")
    db = TestingSessionLocal()
    try:
        row = db.get(VaultItem, item_id)
        assert row is not None
        row.nonce_b64 = "dGVzdA=="  # 4 bytes base64, wrong for AES-GCM
        row.ciphertext_b64 = "dGVzdA=="
        db.commit()
    finally:
        db.close()
    r = client.get(f"/vault/items/{item_id}", headers=headers)
    assert r.status_code == 404


def test_patch_is_favorite_via_api(client):
    headers, suffix = _setup_user(client)
    item_id = _create_item(client, headers, f"f-{suffix}", "note", "x")
    r = client.patch(
        f"/vault/items/{item_id}",
        json={"is_favorite": True},
        headers=headers,
    )
    assert r.status_code == 200
    assert r.json()["is_favorite"] is True


def test_toggle_favorite_missing_item_returns_404(client):
    headers, suffix = _setup_user(client)
    r = client.post("/vault/items/999999/favorite", headers=headers)
    assert r.status_code == 404


def test_delete_missing_item_returns_404(client):
    headers, suffix = _setup_user(client)
    r = client.delete("/vault/items/999999", headers=headers)
    assert r.status_code == 404


def test_delete_existing_item_returns_204(client):
    headers, suffix = _setup_user(client)
    item_id = _create_item(client, headers, f"del-{suffix}", "note", "bye")
    r = client.delete(f"/vault/items/{item_id}", headers=headers)
    assert r.status_code == 204
    assert client.get(f"/vault/items/{item_id}", headers=headers).status_code == 404
