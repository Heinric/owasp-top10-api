"""A08 Software or Data Integrity Failures: signed webhooks."""

import json
import time

from secureapi import webhooks

SECRET = "whsec-test"


def send(client, event: dict, secret: str = SECRET, ts: int | None = None, tamper: bool = False):
    body = json.dumps(event).encode()
    header = webhooks.sign(secret, body, ts or int(time.time()))
    if tamper:
        body = body.replace(b"1000", b"9999")
    return client.post("/webhooks/payments", content=body, headers={"X-Signature": header,
                                                                      "Content-Type": "application/json"})


EVENT = {"id": "evt_1", "type": "payment.succeeded", "order_id": "o1", "amount_cents": 1000}


def test_valid_webhook_is_processed_once(client):
    assert send(client, EVENT).json() == {"status": "processed"}
    assert send(client, EVENT).json() == {"status": "duplicate"}  # replay


def test_unsigned_tampered_or_wrongly_signed_webhooks_are_rejected(client):
    assert client.post("/webhooks/payments", json=EVENT).status_code == 401
    assert send(client, {**EVENT, "id": "evt_2"}, tamper=True).status_code == 401
    assert send(client, {**EVENT, "id": "evt_3"}, secret="guessed").status_code == 401


def test_old_signed_requests_cannot_be_replayed_later(client):
    assert send(client, {**EVENT, "id": "evt_4"}, ts=int(time.time()) - 3600).status_code == 401


def test_payload_must_match_the_schema(client):
    assert send(client, {**EVENT, "id": "evt_5", "type": "payment.anything"}).status_code == 422
