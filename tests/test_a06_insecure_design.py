"""A06 Insecure Design: business rules enforced on the server, abuse cases tested."""

import threading

from tests.conftest import new_order


def refund(client, headers, order_id, amount, key):
    return client.post(f"/orders/{order_id}/refunds", headers={**headers, "Idempotency-Key": key},
                       json={"amount_cents": amount})


def test_refund_cannot_exceed_what_is_left(client, alice):
    order_id = new_order(client, alice, total=1000)
    assert refund(client, alice, order_id, 600, "key-00000001").status_code == 201
    assert refund(client, alice, order_id, 600, "key-00000002").status_code == 409
    assert client.get(f"/orders/{order_id}", headers=alice).json()["refunded_cents"] == 600


def test_negative_or_zero_amounts_are_rejected(client, alice):
    order_id = new_order(client, alice)
    assert refund(client, alice, order_id, -500, "key-00000003").status_code == 422
    assert refund(client, alice, order_id, 0, "key-00000004").status_code == 422


def test_same_idempotency_key_refunds_once(client, alice):
    order_id = new_order(client, alice, total=1000)
    first = refund(client, alice, order_id, 300, "retry-key-1").json()
    again = refund(client, alice, order_id, 300, "retry-key-1").json()
    assert again["refund_id"] == first["refund_id"] and again["replayed"] is True
    assert client.get(f"/orders/{order_id}", headers=alice).json()["refunded_cents"] == 300


def test_parallel_refunds_cannot_refund_twice(client, alice):
    order_id = new_order(client, alice, total=1000)
    codes = []

    def go(i):
        codes.append(refund(client, alice, order_id, 1000, f"parallel-{i:04d}").status_code)

    threads = [threading.Thread(target=go, args=(i,)) for i in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(codes) == [201, 409, 409, 409]
    assert client.get(f"/orders/{order_id}", headers=alice).json()["refunded_cents"] == 1000


def test_refunds_are_rate_limited_per_user(client, alice):
    order_id = new_order(client, alice, total=1_000_000)
    codes = [refund(client, alice, order_id, 1, f"rate-key-{i:03d}").status_code for i in range(6)]
    assert codes[:5] == [201] * 5 and codes[5] == 429


def test_large_bodies_are_rejected_before_parsing(client, alice):
    r = client.post("/orders", headers={**alice, "Content-Type": "application/json"},
                    content=b"{" + b" " * (70 * 1024) + b"}")
    assert r.status_code == 413
