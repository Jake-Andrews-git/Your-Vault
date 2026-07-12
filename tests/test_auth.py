def test_register_login_me(client):
    register_payload = {"email": "user@example.com", "password": "password123"}
    register_response = client.post("/auth/register", json=register_payload)
    assert register_response.status_code == 201
    user_data = register_response.json()
    assert user_data["email"] == register_payload["email"]

    login_response = client.post(
        "/auth/login",
        data={"username": register_payload["email"], "password": register_payload["password"]},
    )
    assert login_response.status_code == 200
    token = login_response.json()["access_token"]

    me_response = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_response.status_code == 200
    me_data = me_response.json()
    assert me_data["email"] == register_payload["email"]


def test_lockout_after_5_bad_logins(client):
    email, password = "lockout@example.com", "correct-password"
    client.post("/auth/register", json={"email": email, "password": password})

    for _ in range(5):
        resp = client.post("/auth/login", data={"username": email, "password": "wrong"})
        assert resp.status_code == 401

    correct_resp = client.post("/auth/login", data={"username": email, "password": password})
    assert correct_resp.status_code == 401, "Account should be locked after 5 failures"


def test_web_login_page_includes_csrf_in_form_on_first_visit(client):
    client.cookies.clear()
    r = client.get("/web/login")
    assert r.status_code == 200
    cookie = client.cookies.get("csrf_token")
    assert cookie and len(cookie) > 10
    assert f'value="{cookie}"' in r.text


def test_health_endpoint(client):
    r = client.get("/health/")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_duplicate_registration_returns_409(client):
    payload = {"email": "dup@example.com", "password": "password123"}
    client.post("/auth/register", json=payload)
    r = client.post("/auth/register", json=payload)
    assert r.status_code == 409


def test_invalid_token_returns_401(client):
    r = client.get("/auth/me", headers={"Authorization": "Bearer bad.token.value"})
    assert r.status_code == 401


def test_root_redirects_to_login(client):
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 307
    assert r.headers["location"] == "/web/login"