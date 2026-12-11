import copy

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from app import main
from app.main import app, make_token, USERS

PUBLIC = {("POST", "/login"), ("GET", "/health")}


@pytest.fixture(autouse=True)
def fresh_users(monkeypatch):
    monkeypatch.setattr(main, "USERS", copy.deepcopy(USERS))


@pytest.fixture
def client():
    return TestClient(app)


def login(client, name):
    r = client.post("/login", json={"username": name, "password": f"{name}-pass-123"})
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


# --- Every protected route rejects anonymous callers --------------------------
# This test lists the app's routes itself, so a new endpoint that someone forgets
# to protect fails the build automatically.
def protected_routes():
    for route in app.routes:
        if isinstance(route, APIRoute):
            for method in route.methods:
                if (method, route.path) not in PUBLIC:
                    yield method, route.path.replace("{username}", "sam")


@pytest.mark.parametrize("method,path", list(protected_routes()))
def test_every_protected_route_requires_a_token(client, method, path):
    assert client.request(method, path).status_code == 401


# --- Login -------------------------------------------------------------------
def test_login_wrong_password(client):
    r = client.post("/login", json={"username": "pat", "password": "nope"})
    assert r.status_code == 401


def test_unknown_user_gets_same_error_as_wrong_password(client):
    a = client.post("/login", json={"username": "ghost", "password": "x"})
    b = client.post("/login", json={"username": "pat", "password": "x"})
    assert a.status_code == b.status_code == 401 and a.json() == b.json()


# --- Tokens ------------------------------------------------------------------
def test_expired_token_rejected(client):
    old = make_token(main.USERS["pat"], minutes=-1)
    assert client.get("/me", headers={"Authorization": f"Bearer {old}"}).status_code == 401


def test_tampered_token_rejected(client):
    h = login(client, "pat")
    h["Authorization"] = h["Authorization"][:-2] + "xx"
    assert client.get("/me", headers=h).status_code == 401


def test_alg_none_token_rejected(client):
    import jwt
    forged = jwt.encode({"sub": "admin", "role": "admin"}, key="", algorithm="none")
    assert client.get("/me", headers={"Authorization": f"Bearer {forged}"}).status_code == 401


# --- Authorization by role ---------------------------------------------------
def test_patient_sees_only_own_appointments(client):
    rows = client.get("/appointments", headers=login(client, "pat")).json()
    assert {r["id"] for r in rows} == {101, 103}


def test_staff_sees_all_appointments(client):
    assert len(client.get("/appointments", headers=login(client, "nurse")).json()) == 3


@pytest.mark.parametrize("who", ["pat", "nurse"])
def test_non_admin_cannot_delete_users(client, who):
    assert client.delete("/admin/users/sam", headers=login(client, who)).status_code == 403


def test_admin_can_delete_user(client):
    assert client.delete("/admin/users/sam", headers=login(client, "admin")).status_code == 204
