"""A07 Authentication Failures."""

from datetime import UTC, datetime, timedelta

import jwt
import pytest
from fastapi.testclient import TestClient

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


def test_account_is_throttled_after_five_failures_from_the_same_source(client, alice):
    for _ in range(5):
        client.post("/auth/login", json={"email": "alice@example.com", "password": "wrong password!"})
    r = client.post("/auth/login", json={"email": "alice@example.com", "password": PASSWORD})
    assert r.status_code == 429 and r.headers["retry-after"] == "900"


def from_ip(client, ip: str) -> TestClient:
    return TestClient(client.app, client=(ip, 50000), raise_server_exceptions=False)


def test_attacker_cannot_lock_the_owner_out(client, alice):
    attacker = from_ip(client, "203.0.113.7")
    for _ in range(6):
        attacker.post("/auth/login", json={"email": "alice@example.com", "password": "guessing guessing"})
    assert attacker.post("/auth/login", json={"email": "alice@example.com", "password": PASSWORD}).status_code == 429
    owner = from_ip(client, "198.51.100.20")
    assert owner.post("/auth/login", json={"email": "alice@example.com", "password": PASSWORD}).status_code == 200


def test_distributed_attack_on_one_account_is_stopped_and_alerted(client, alice, caplog):
    with caplog.at_level("INFO", logger="secureapi.audit"):
        for i in range(50):  # one attempt from each of 50 addresses
            from_ip(client, f"10.1.{i // 250}.{i % 250 + 1}").post(
                "/auth/login", json={"email": "alice@example.com", "password": "guessing guessing"}
            )
    r = from_ip(client, "192.0.2.99").post("/auth/login", json={"email": "alice@example.com", "password": PASSWORD})
    assert r.status_code == 429
    assert '"event": "account_under_attack"' in caplog.text


def forge(claims: dict, secret: str = "test-secret-with-more-than-32-characters!!", alg: str = "HS256") -> str:
    base = {
        "sub": "x",
        "role": "admin",
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": datetime.now(UTC),
        "exp": datetime.now(UTC) + timedelta(minutes=5),
    }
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
