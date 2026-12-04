"""A04 Cryptographic Failures."""

import pytest
from cryptography.exceptions import InvalidTag

from secureapi.crypto import FieldCipher, hash_password, verify_password
from tests.conftest import new_order


def test_passwords_are_stored_with_argon2id(client):
    client.post("/auth/register", json={"email": "erin@example.com", "password": "a long and unusual passphrase"})
    stored = client.app.state.db.user_by_email("erin@example.com")["password_hash"]
    assert stored.startswith("$argon2id$") and "passphrase" not in stored


def test_same_password_gives_different_hashes():
    assert hash_password("same password here") != hash_password("same password here")
    assert verify_password(hash_password("same password here"), "same password here")


def test_address_is_encrypted_at_rest_and_readable_by_the_owner(client, alice):
    order_id = new_order(client, alice)
    raw = client.app.state.db.query("SELECT address_enc FROM orders WHERE id = ?", (order_id,))[0][0]
    assert b"Rua das Flores" not in raw
    assert client.get(f"/orders/{order_id}", headers=alice).json()["address"] == "Rua das Flores 10"


def test_ciphertext_moved_to_another_record_does_not_decrypt():
    cipher = FieldCipher(b"k" * 32)
    blob = cipher.encrypt("secret address", "order-1")
    with pytest.raises(InvalidTag):
        cipher.decrypt(blob, "order-2")


def test_address_is_not_in_listings(client, alice):
    new_order(client, alice)
    assert "address" not in client.get("/orders", headers=alice).json()[0]
