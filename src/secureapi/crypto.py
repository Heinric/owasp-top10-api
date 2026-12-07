"""Passwords, tokens and encryption at rest (A04 Cryptographic Failures, A07 Authentication Failures).

- Passwords: Argon2id, never a fast hash like SHA-256.
- Tokens: short-lived JWT, algorithm pinned on decode, issuer/audience/expiry required.
- Sensitive fields: AES-256-GCM with a random nonce; the record id is bound as
  associated data, so a ciphertext copied to another row does not decrypt.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ISSUER = "secureapi"
AUDIENCE = "secureapi-clients"
_hasher = PasswordHasher()  # Argon2id with the library's current recommended parameters
# Verified when the email does not exist, so a login takes the same time either way (no user enumeration).
_DUMMY_HASH = _hasher.hash("not-a-real-password-just-for-timing")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(stored_hash: str | None, password: str) -> bool:
    try:
        return _hasher.verify(stored_hash or _DUMMY_HASH, password) and stored_hash is not None
    except (VerificationError, InvalidHashError):
        return False


def issue_token(secret: str, user_id: str, role: str, minutes: int) -> str:
    now = datetime.now(UTC)
    claims = {
        "sub": user_id,
        "role": role,
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": now,
        "exp": now + timedelta(minutes=minutes),
    }
    return jwt.encode(claims, secret, algorithm="HS256")


def decode_token(secret: str, token: str) -> dict:
    """Raises jwt.InvalidTokenError on anything unexpected, including `alg: none`."""
    return jwt.decode(
        token,
        secret,
        algorithms=["HS256"],
        audience=AUDIENCE,
        issuer=ISSUER,
        options={"require": ["exp", "iat", "sub", "iss", "aud"]},
    )


class FieldCipher:
    def __init__(self, key: bytes) -> None:
        self._aead = AESGCM(key)

    def encrypt(self, plaintext: str, record_id: str) -> bytes:
        nonce = os.urandom(12)
        return nonce + self._aead.encrypt(nonce, plaintext.encode(), record_id.encode())

    def decrypt(self, blob: bytes, record_id: str) -> str:
        return self._aead.decrypt(blob[:12], blob[12:], record_id.encode()).decode()
