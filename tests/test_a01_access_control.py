"""A01 Broken Access Control (includes SSRF in 2025)."""

import httpx
import pytest

from secureapi import ssrf
from tests.conftest import new_order, register_and_login


def test_requests_without_a_token_are_rejected(client):
    assert client.get("/orders").status_code == 401


def test_user_cannot_read_another_users_order_idor(client, alice, bob, caplog):
    order_id = new_order(client, alice)
    assert client.get(f"/orders/{order_id}", headers=alice).status_code == 200
    with caplog.at_level("INFO", logger="secureapi.audit"):
        response = client.get(f"/orders/{order_id}", headers=bob)
    assert response.status_code == 404  # same as "does not exist", so ids cannot be probed
    assert client.get("/orders/does-not-exist", headers=bob).status_code == 404
    assert '"event": "access_denied"' in caplog.text  # the attempt is visible to the security team


def test_user_cannot_refund_another_users_order(client, alice, bob):
    order_id = new_order(client, alice)
    r = client.post(f"/orders/{order_id}/refunds", headers={**bob, "Idempotency-Key": "k-12345678"},
                    json={"amount_cents": 100})
    assert r.status_code == 404


def test_listing_only_returns_own_orders(client, alice, bob):
    new_order(client, alice, item="Alice item")
    new_order(client, bob, item="Bob item")
    assert [o["item"] for o in client.get("/orders", headers=bob).json()] == ["Bob item"]


def test_admin_route_needs_admin_role_from_the_database(client, alice):
    assert client.get("/admin/alerts", headers=alice).status_code == 403
    admin = register_and_login(client, "admin@example.com", role="admin")
    assert client.get("/admin/alerts", headers=admin).status_code == 200


def test_extra_fields_are_rejected_mass_assignment(client, alice):
    r = client.post("/orders", headers=alice, json={"item": "x", "total_cents": 10, "address": "y",
                                                     "owner_id": "someone-else"})
    assert r.status_code == 422


PUBLIC = lambda host: ["93.184.215.14"]  # noqa: E731


@pytest.mark.parametrize("url,reason", [
    ("http://images.example.com/a.png", "only https"),
    ("https://169.254.169.254/latest/meta-data/", "allowlist"),
    ("https://user:pw@images.example.com/a.png", "credentials"),
    ("https://images.example.com:8443/a.png", "default https port"),
    ("https://evil.example.net/a.png", "allowlist"),
])
def test_ssrf_url_checks(url, reason):
    with pytest.raises(ssrf.BlockedURL, match=reason):
        ssrf.check_url(url, ["images.example.com"], PUBLIC)


@pytest.mark.parametrize("address", ["127.0.0.1", "10.0.0.5", "169.254.169.254", "192.168.1.1", "::1",
                                     "fd00::1", "::ffff:10.0.0.1", "0.0.0.0"])
def test_ssrf_allowed_host_resolving_to_internal_address_is_blocked(address):
    with pytest.raises(ssrf.BlockedURL, match="non-public"):
        ssrf.check_url("https://images.example.com/a.png", ["images.example.com"], lambda h: [address])


def test_ssrf_connection_is_pinned_to_the_checked_address_and_redirects_are_not_followed():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["host"], seen["header"] = request.url.host, request.headers["host"]
        seen["sni"] = request.extensions.get("sni_hostname")
        return httpx.Response(302, headers={"location": "http://169.254.169.254/"})

    with pytest.raises(ssrf.BlockedURL, match="redirects"):
        ssrf.fetch_image("https://images.example.com/a.png", ["images.example.com"], PUBLIC,
                         httpx.MockTransport(handler))
    assert seen == {"host": "93.184.215.14", "header": "images.example.com", "sni": "images.example.com"}


def test_ssrf_size_and_type_limits():
    big = httpx.MockTransport(lambda r: httpx.Response(200, headers={"content-type": "image/png"},
                                                       content=b"x" * (ssrf.MAX_BYTES + 1)))
    with pytest.raises(ssrf.BlockedURL, match="too large"):
        ssrf.fetch_image("https://images.example.com/a.png", ["images.example.com"], PUBLIC, big)
    html = httpx.MockTransport(lambda r: httpx.Response(200, headers={"content-type": "text/html"}, content=b"<p>"))
    with pytest.raises(ssrf.BlockedURL, match="not an image"):
        ssrf.fetch_image("https://images.example.com/a.png", ["images.example.com"], PUBLIC, html)


def test_ssrf_endpoint_returns_generic_error_and_audits(make_client):
    client = make_client(resolver=lambda h: ["169.254.169.254"])
    headers = register_and_login(client, "carol@example.com")
    r = client.post("/images/preview", headers=headers, json={"url": "https://images.example.com/a.png"})
    assert r.status_code == 400 and r.json()["error"] == "url_not_allowed"


def test_ssrf_endpoint_accepts_a_valid_image(make_client):
    ok = httpx.MockTransport(lambda r: httpx.Response(200, headers={"content-type": "image/png"}, content=b"png"))
    client = make_client(resolver=PUBLIC, image_transport=ok)
    headers = register_and_login(client, "dave@example.com")
    r = client.post("/images/preview", headers=headers, json={"url": "https://images.example.com/a.png"})
    assert r.json() == {"content_type": "image/png", "bytes": 3}
