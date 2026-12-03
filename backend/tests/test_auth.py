"""User accounts: registration, sign-in, tokens and the AUTH_REQUIRED guard on the API."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app.api import deps
from app.core.config import Settings, get_settings
from app.core.exceptions import AuthenticationError
from app.main import app
from app.models import User
from app.services.auth.passwords import hash_password, verify_password
from app.services.auth.tokens import ALGORITHM, SECRET_FILE, issue_token, signing_key, user_id_from_token

PASSWORD = "sentinel123"


def make_settings(tmp_path: Path, **overrides) -> Settings:
    values = {"repository_workspace": str(tmp_path / "ws"), "auth_required": True, "auth_password_iterations": 1000}
    values.update(overrides)
    return Settings(_env_file=None, **values)


@pytest.fixture
def make_client(engine, tmp_path: Path):
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, future=True)

    def override_db():
        session = factory()
        try:
            yield session
        finally:
            session.close()

    def build(**overrides) -> TestClient:
        settings = make_settings(tmp_path, **overrides)
        app.dependency_overrides[deps.get_db] = override_db
        app.dependency_overrides[get_settings] = lambda: settings
        client = TestClient(app)
        client.settings = settings
        return client

    yield build
    app.dependency_overrides.clear()


def register(client: TestClient, email: str = "lokesh@example.com", password: str = PASSWORD, name: str = "Lokesh Lella"):
    return client.post("/api/auth/register", json={"full_name": name, "email": email, "password": password})


def auth_header(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


# ---------------------------------------------------------------- passwords


def test_password_hash_is_salted_and_verifies():
    first, second = hash_password(PASSWORD, 1000), hash_password(PASSWORD, 1000)
    assert first != second  # random salt
    assert first.startswith("pbkdf2_sha256$1000$") and PASSWORD not in first
    assert verify_password(PASSWORD, first) and verify_password(PASSWORD, second)
    assert not verify_password("wrong-password1", first)


@pytest.mark.parametrize("stored", ["", "plain", "md5$1$a$b", "pbkdf2_sha256$x$a$b", "pbkdf2_sha256$10$%%%$%%%"])
def test_malformed_hashes_never_verify(stored):
    assert verify_password(PASSWORD, stored) is False


# ---------------------------------------------------------------- tokens


def test_token_round_trip_and_tampering(tmp_path):
    settings = make_settings(tmp_path)
    issued = issue_token(42, settings)
    assert issued.expires_in == settings.auth_token_ttl_minutes * 60
    assert user_id_from_token(issued.token, settings) == 42
    head, body, signature = issued.token.split(".")
    with pytest.raises(AuthenticationError):
        user_id_from_token(f"{head}.{body}.{signature[::-1]}", settings)
    with pytest.raises(AuthenticationError):
        user_id_from_token(issued.token, make_settings(tmp_path, auth_secret_key="another-secret-key-that-is-long-enough-123"))


def test_expired_and_unsigned_tokens_are_rejected(tmp_path):
    settings = make_settings(tmp_path)
    old = issue_token(7, settings, now=datetime.now(timezone.utc) - timedelta(minutes=settings.auth_token_ttl_minutes + 1))
    with pytest.raises(AuthenticationError, match="expired"):
        user_id_from_token(old.token, settings)
    unsigned = jwt.encode({"sub": "7", "iss": "sentinel-chain", "iat": 1, "exp": 4_000_000_000}, key="", algorithm="none")
    with pytest.raises(AuthenticationError):
        user_id_from_token(unsigned, settings)


def test_generated_signing_key_is_persisted_privately(tmp_path):
    settings = make_settings(tmp_path)
    key = signing_key(settings)
    path = settings.workspace_path / SECRET_FILE
    assert path.read_text() == key and len(key) >= 32
    assert path.stat().st_mode & 0o077 == 0
    assert signing_key(settings) == key  # reused, so tokens survive a restart
    assert signing_key(make_settings(tmp_path, auth_secret_key="configured-key-of-sufficient-length-0001")) == "configured-key-of-sufficient-length-0001"


# ---------------------------------------------------------------- API


def test_register_signs_in_and_never_returns_the_password(make_client, engine):
    client = make_client()
    response = register(client, email="  Lokesh@Example.com ")
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["token_type"] == "bearer" and body["access_token"]
    assert body["user"]["email"] == "lokesh@example.com" and body["user"]["full_name"] == "Lokesh Lella"
    assert "password" not in response.text and "password_hash" not in response.text
    me = client.get("/api/auth/me", headers=auth_header(body["access_token"]))
    assert me.status_code == 200 and me.json()["email"] == "lokesh@example.com"
    with sessionmaker(bind=engine)() as session:
        stored = session.query(User).one()
        assert stored.password_hash.startswith("pbkdf2_sha256$") and PASSWORD not in stored.password_hash


@pytest.mark.parametrize(
    ("payload", "field"),
    [
        ({"full_name": "L", "email": "a@b.co", "password": PASSWORD}, "full_name"),
        ({"full_name": "Lokesh", "email": "not-an-email", "password": PASSWORD}, "email"),
        ({"full_name": "Lokesh", "email": "a@b.co", "password": "short1"}, "password"),
        ({"full_name": "Lokesh", "email": "a@b.co", "password": "lettersonly"}, "password"),
        ({"full_name": "Lokesh", "email": "a@b.co", "password": "1234567890"}, "password"),
    ],
)
def test_register_validates_input_with_readable_messages(make_client, payload, field):
    response = make_client().post("/api/auth/register", json=payload)
    assert response.status_code == 400
    assert response.json()["details"]["field"] == field


def test_duplicate_email_is_a_conflict_case_insensitively(make_client):
    client = make_client()
    assert register(client).status_code == 201
    response = register(client, email="LOKESH@example.com")
    assert response.status_code == 409
    assert "already exists" in response.json()["message"]


def test_login_success_and_one_message_for_every_failure(make_client):
    client = make_client()
    register(client)
    ok = client.post("/api/auth/login", json={"email": "LOKESH@example.com", "password": PASSWORD})
    assert ok.status_code == 200 and ok.json()["user"]["last_login_at"]
    wrong_password = client.post("/api/auth/login", json={"email": "lokesh@example.com", "password": "nope12345"})
    unknown_email = client.post("/api/auth/login", json={"email": "ghost@example.com", "password": PASSWORD})
    for response in (wrong_password, unknown_email):
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"
        assert response.json()["message"] == "Incorrect email or password."


def test_protected_routes_need_a_valid_token_when_auth_is_required(make_client):
    client = make_client()
    assert client.get("/api/dashboard").status_code == 401
    assert client.get("/api/repositories", headers=auth_header("not-a-token")).status_code == 401
    token = register(client).json()["access_token"]
    assert client.get("/api/dashboard", headers=auth_header(token)).status_code == 200
    assert client.get("/api/repositories", headers=auth_header(token)).status_code == 200


def test_open_routes_stay_open(make_client, monkeypatch):
    monkeypatch.setattr("app.api.routes.health.check_database", lambda: (True, "fake"))
    monkeypatch.setattr("app.api.routes.health.check_neo4j", lambda: (True, "fake"))
    monkeypatch.setattr("app.api.routes.health._check_ollama", lambda: (True, "fake"))
    monkeypatch.setattr("app.api.routes.health._check_docker", lambda: (True, "fake"))
    monkeypatch.setattr("app.api.routes.health._check_github", lambda: (True, "fake"))
    client = make_client()
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/features").status_code == 200
    assert client.get("/api/auth/config").json() == {"auth_required": True}


def test_deleted_or_deactivated_accounts_lose_access(make_client, engine):
    client = make_client()
    token = register(client).json()["access_token"]
    with sessionmaker(bind=engine)() as session:
        user = session.query(User).one()
        user.is_active = False
        session.commit()
    response = client.get("/api/auth/me", headers=auth_header(token))
    assert response.status_code == 401
    assert client.post("/api/auth/login", json={"email": "lokesh@example.com", "password": PASSWORD}).status_code == 401


def test_auth_can_be_switched_off_for_scripted_setups(make_client):
    client = make_client(auth_required=False)
    assert client.get("/api/auth/config").json() == {"auth_required": False}
    assert client.get("/api/dashboard").status_code == 200
    assert client.get("/api/auth/me").status_code == 401  # "who am I" still needs a token


def test_token_signed_with_the_configured_algorithm_only(make_client):
    client = make_client()
    register(client)
    forged = jwt.encode(
        {"sub": "1", "iss": "sentinel-chain", "iat": 1, "exp": 4_000_000_000},
        key="guessed-key-guessed-key-guessed-key-1234",
        algorithm=ALGORITHM,
    )
    assert client.get("/api/auth/me", headers=auth_header(forged)).status_code == 401
