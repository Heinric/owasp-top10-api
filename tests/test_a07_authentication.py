"""A07 Authentication Failures."""

from datetime import UTC, datetime, timedelta

import jwt
import pytest

from secureapi.crypto import AUDIENCE, ISSUER
from tests.conftest import PASSWORD, register_and_login


@pytest.mark.parametrize("password", ["short", "password1234", "alice@example.com-is-me", "aaaaaaaaaaaaaaaa"])
def test_weak_passwords_are_refused(client, password):
    r = client.post("/auth/register", json={"email": "alice@example.com", "password": password})
    assert r.status_code == 400 and r.json()["error"]["code"] == "weak_password"


def test_registration_does_not_reveal_existing_accounts(client):
    body = {"email": "frank@example.com", "password": PASSWORD}
    assert client.post("/auth/register", json=body).json() == client.post("/auth/register", json=body).json()


def test_login_errors_are_the_same_for_unknown_user_and_wrong_password(client, alice):
    wrong = client.post("/auth/login", json={"email": "alice@example.com", "password": "nope nope nope"})
    unknown = client.post("/auth/login", json={"email": "ghost@example.com", "password": "nope nope nope"})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json()["error"] == unknown.json()["error"]


def test_account_is_throttled_after_five_failures(client, alice):
    for _ in range(5):
        client.post("/auth/login", json={"email": "alice@example.com", "password": "wrong password!"})
    r = client.post("/auth/login", json={"email": "alice@example.com", "password": PASSWORD})
    assert r.status_code == 429 and r.headers["retry-after"] == "900"


def forge(claims: dict, secret: str = "test-secret-with-more-than-32-characters!!", alg: str = "HS256") -> str:
    base = {"sub": "x", "role": "admin", "iss": ISSUER, "aud": AUDIENCE, "iat": datetime.now(UTC),
            "exp": datetime.now(UTC) + timedelta(minutes=5)}
    return jwt.encode({**base, **claims}, secret, algorithm=alg)


def test_tokens_with_wrong_secret_alg_none_expired_or_wrong_audience_are_rejected(client, alice):
    user_id = client.get("/me", headers=alice).json()["id"]
    bad_tokens = [
        forge({"sub": user_id}, secret="another-secret-that-is-long-enough-123"),
        jwt.encode({"sub": user_id, "iss": ISSUER, "aud": AUDIENCE}, None, algorithm="none"),
        forge({"sub": user_id, "exp": datetime.now(UTC) - timedelta(seconds=1)}),
        forge({"sub": user_id, "aud": "another-api"}),
        "not-a-jwt",
    ]
    for token in bad_tokens:
        assert client.get("/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_role_comes_from_the_database_not_from_the_token(client, alice):
    user_id = client.get("/me", headers=alice).json()["id"]
    token = forge({"sub": user_id, "role": "admin"})  # valid signature, but alice is a customer
    assert client.get("/admin/alerts", headers={"Authorization": f"Bearer {token}"}).status_code == 403


def test_tokens_are_short_lived(client):
    headers = register_and_login(client, "gina@example.com")
    claims = jwt.decode(headers["Authorization"].split()[1], options={"verify_signature": False})
    assert claims["exp"] - claims["iat"] <= 15 * 60
