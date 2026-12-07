# Threat model

A06 (Insecure Design) is about flaws that no amount of clean code fixes, because the design never considered the abuse. So before the code, I wrote down what can go wrong in this API and which control handles it. STRIDE is used only as a checklist.

## What the API does

Customers create orders, list and search their own orders, ask for refunds and send an image URL to preview. A payment provider calls a webhook. Admins read security alerts.

## Assets

- Customer data: email, password hash, shipping address.
- Money: refunds.
- The server's network position (it can reach internal services and the cloud metadata endpoint).

## Threats and controls

| Threat | STRIDE | Control | Where |
|---|---|---|---|
| A user reads or refunds another user's order by changing the id | Elevation of privilege | Every order query filters by owner; 404 for "not yours" | `db.py`, `app.py` (A01) |
| A user sends `role` or `owner_id` in the body | Tampering | Schemas forbid unknown fields | `app.py` (A01) |
| The image URL points to 169.254.169.254 or an internal host | Information disclosure | https only, allowlist, public IPs only, pinned connection, no redirects | `ssrf.py` (A01) |
| Credential stuffing or brute force | Spoofing | Throttle per account and source IP, higher per-account limit with alert, per-IP limit, generic error | `app.py`, `ratelimit.py`, `audit.py` (A07, A09) |
| A forged or modified token | Spoofing | HS256 pinned, issuer, audience and expiry required, role read from the database | `crypto.py` (A07) |
| Refund larger than the order, negative, or repeated by a retry | Tampering | Rules on the server, idempotency key, one write transaction | `db.py` (A06) |
| Two refunds at the same time | Tampering | `BEGIN IMMEDIATE` around check and update | `db.py` (A06) |
| Fake or replayed payment webhook | Spoofing | HMAC signature, 5-minute window, event id stored | `webhooks.py` (A08) |
| SQL injection in search or sorting | Tampering | Bound parameters, LIKE escaping, ORDER BY allowlist | `db.py` (A05) |
| Database leak exposes addresses and passwords | Information disclosure | Argon2id, AES-256-GCM per field bound to the record | `crypto.py` (A04) |
| Error messages reveal internals | Information disclosure | Generic errors with request id; validation errors do not echo input | `app.py` (A10) |
| Payment provider times out in the middle of a refund | Tampering | Provider call inside the transaction; failure rolls back | `db.py`, `app.py` (A10) |
| Locking a victim out by failing their login on purpose | Denial of service | The tight limit is per account and source IP, so failures from the attacker do not block the owner | `app.py` (A07) |
| Huge request bodies | Denial of service | Size limit before parsing, rate limits | `app.py` (A06) |
| Compromised or vulnerable dependency | Tampering | Lock file with hashes, pip-audit, SBOM, Dependabot, pinned actions | CI (A03) |
| Attack goes unnoticed | Repudiation | JSON audit log with request id, alert rule | `audit.py` (A09) |

## Out of scope for this project

- TLS termination (done by the load balancer; HSTS is still sent).
- MFA and session revocation (in the roadmap).
- A distributed rate limiter (in memory here, Redis with more than one replica).
