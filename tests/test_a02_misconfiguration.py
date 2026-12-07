"""A02 Security Misconfiguration."""

import base64

import pytest

from secureapi.app import create_app
from secureapi.config import ConfigError, load_settings
from tests.conftest import ENV


def test_security_headers_on_every_response(client):
    headers = client.get("/health").headers
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert "default-src 'none'" in headers["content-security-policy"]
    assert headers["strict-transport-security"].startswith("max-age=")
    assert headers["cache-control"] == "no-store"
    assert "x-request-id" in headers


@pytest.mark.parametrize(
    "override,message",
    [
        ({"JWT_SECRET": ""}, "JWT_SECRET is required"),
        ({"JWT_SECRET": "short"}, "at least 32"),
        ({"ENCRYPTION_KEY": base64.b64encode(b"short").decode()}, "32 bytes"),
        ({"CORS_ORIGINS": "*"}, "explicit https origins"),
        ({"APP_ENV": "staging-ish"}, "APP_ENV"),
    ],
)
def test_production_refuses_to_start_with_unsafe_settings(override, message):
    with pytest.raises(ConfigError, match=message):
        load_settings({**ENV, "APP_ENV": "prod", **override})


def test_docs_and_schema_are_off_in_production():
    from fastapi.testclient import TestClient

    client = TestClient(create_app(load_settings({**ENV, "APP_ENV": "prod", "CORS_ORIGINS": "https://shop.example"})))
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_cors_only_allows_configured_origins():
    from fastapi.testclient import TestClient

    client = TestClient(create_app(load_settings({**ENV, "CORS_ORIGINS": "https://shop.example"})))
    pre = {"Access-Control-Request-Method": "GET"}
    good = client.options("/health", headers={"Origin": "https://shop.example", **pre})
    bad = client.options("/health", headers={"Origin": "https://evil.example", **pre})
    assert good.headers.get("access-control-allow-origin") == "https://shop.example"
    assert "access-control-allow-origin" not in bad.headers
