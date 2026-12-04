import base64

import pytest
from fastapi.testclient import TestClient

from secureapi.app import create_app
from secureapi.config import load_settings
from secureapi.crypto import hash_password

ENV = {
    "APP_ENV": "test",
    "JWT_SECRET": "test-secret-with-more-than-32-characters!!",
    "ENCRYPTION_KEY": base64.b64encode(b"k" * 32).decode(),
    "WEBHOOK_SECRET": "whsec-test",
    "IMAGE_HOSTS": "images.example.com",
}
PASSWORD = "a long and unusual passphrase"


@pytest.fixture
def settings():
    return load_settings(ENV)


@pytest.fixture
def make_client(settings):
    def make(**kwargs):
        app = create_app(settings, **kwargs)
        return TestClient(app, raise_server_exceptions=False)
    return make


@pytest.fixture
def client(make_client):
    return make_client()


def register_and_login(client, email: str, role: str = "customer") -> dict:
    db = client.app.state.db
    if db.user_by_email(email) is None:
        db.create_user(email, hash_password(PASSWORD), role)
    token = client.post("/auth/login", json={"email": email, "password": PASSWORD}).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def alice(client):
    return register_and_login(client, "alice@example.com")


@pytest.fixture
def bob(client):
    return register_and_login(client, "bob@example.com")


def new_order(client, headers, item="Coffee beans", total=5000):
    return client.post("/orders", headers=headers,
                       json={"item": item, "total_cents": total, "address": "Rua das Flores 10"}).json()["id"]
