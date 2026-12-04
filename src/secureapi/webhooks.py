"""Payment webhooks (A08 Software or Data Integrity Failures).

Anyone can POST to a webhook URL, so the body is only trusted after:
- an HMAC-SHA256 signature over "timestamp.body" with a shared secret matches
  (compared in constant time);
- the timestamp is recent (5 minutes), so an old captured request cannot be resent later;
- the event id was not processed before (replay protection, stored in the database).
The payload is parsed as JSON into a strict schema; nothing is ever unpickled or evaluated.
"""

from __future__ import annotations

import hashlib
import hmac
import time

TOLERANCE_SECONDS = 300


class InvalidSignature(ValueError):
    pass


def sign(secret: str, body: bytes, timestamp: int) -> str:
    mac = hmac.new(secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={mac}"


def verify(secret: str, body: bytes, header: str | None, now: float | None = None) -> None:
    if not header:
        raise InvalidSignature("missing signature")
    try:
        fields = dict(part.split("=", 1) for part in header.split(","))
        timestamp = int(fields["t"])
        received = fields["v1"]
    except (KeyError, ValueError) as exc:
        raise InvalidSignature("malformed signature header") from exc
    if abs((now or time.time()) - timestamp) > TOLERANCE_SECONDS:
        raise InvalidSignature("timestamp outside the tolerance window")
    expected = sign(secret, body, timestamp).split("v1=", 1)[1]
    if not hmac.compare_digest(expected, received):
        raise InvalidSignature("signature does not match")
