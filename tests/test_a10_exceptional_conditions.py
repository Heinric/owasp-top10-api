"""A10 Mishandling of Exceptional Conditions: fail closed, no leaks, no partial state."""

from tests.conftest import new_order, register_and_login


def test_unexpected_errors_return_a_generic_message_with_request_id(client):
    def boom():
        raise RuntimeError("db password is hunter2 at 10.0.0.5")

    client.app.add_api_route("/boom", boom)
    r = client.get("/boom")
    assert r.status_code == 500
    assert r.json()["error"] == "internal_error" and r.json()["request_id"]
    assert "hunter2" not in r.text and "Traceback" not in r.text
    assert r.headers["x-content-type-options"] == "nosniff"


def test_validation_errors_do_not_echo_the_input(client):
    r = client.post("/auth/register", json={"email": "not-an-email", "password": "my secret value"})
    assert r.status_code == 422 and "my secret value" not in r.text and "not-an-email" not in r.text


def test_payment_provider_failure_leaves_no_partial_refund(make_client):
    def down(order_id, amount):
        raise TimeoutError("provider timed out")

    client = make_client(gateway=down)
    headers = register_and_login(client, "henry@example.com")
    order_id = new_order(client, headers, total=1000)
    r = client.post(f"/orders/{order_id}/refunds", headers={**headers, "Idempotency-Key": "key-timeout"},
                    json={"amount_cents": 500})
    assert r.status_code == 502
    assert client.get(f"/orders/{order_id}", headers=headers).json()["refunded_cents"] == 0
    assert client.app.state.db.query("SELECT count(*) FROM refunds")[0][0] == 0


def test_errors_while_checking_identity_deny_access(client, alice, monkeypatch):
    def broken(_user_id):
        raise ConnectionError("database unavailable")

    monkeypatch.setattr(client.app.state.db, "user_by_id", broken)
    r = client.get("/orders", headers=alice)
    assert r.status_code == 500 and "orders" not in r.text  # fails closed: no data, no detail


def test_malformed_authorization_header_is_a_401_not_a_crash(client):
    for value in ["Bearer", "Basic abc", "Bearer a.b", "Bearer " + "x" * 5000]:
        assert client.get("/me", headers={"Authorization": value}).status_code in (401, 403)
