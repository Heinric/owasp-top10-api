# owasp-top10-api

[![ci](https://github.com/Heinric/owasp-top10-api/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Heinric/owasp-top10-api/actions/workflows/ci.yml) [![security](https://github.com/Heinric/owasp-top10-api/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/Heinric/owasp-top10-api/actions/workflows/security.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Heinric/owasp-top10-api/badge)](https://scorecard.dev/viewer/?uri=github.com/Heinric/owasp-top10-api)

I built this to study the [OWASP Top 10:2025](https://owasp.org/Top10/2025/) in practice. It is a small store API (login, orders, refunds, image preview and a payment webhook), and for each category of the list there is a control in the code and a test that tries the attack.

My background is in information security, and what I wanted to show here is that most of these controls are design decisions that are simple to apply when they come from the start, and expensive when they come after an incident.

## The problem

The Top 10 is usually read as a list of attacks. For whoever builds the system, the useful question is the opposite: what does the code need to have so that the attack does not work, and how do I know it is still there after the next change? So each control here has a test, and the tests run in CI.

## Controls by category

| Category | What the API does | Code | Tests |
|---|---|---|---|
| **A01 Broken Access Control** (includes SSRF) | Every order query filters by owner; "not yours" and "does not exist" give the same 404; admin role is read from the database; unknown fields are rejected. Image URLs: https only, host allowlist, DNS resolved once and only public IPs, connection pinned to the checked IP, no redirects, size and type limits | `db.py`, `app.py`, `ssrf.py` | `test_a01_access_control.py` |
| **A02 Security Misconfiguration** | Settings checked at startup: in production the app does not start with missing or weak secrets or with `*` in CORS. Docs off in production, security headers on every response, container runs as a non-root user, no server header | `config.py`, `app.py`, `Dockerfile` | `test_a02_misconfiguration.py` |
| **A03 Software Supply Chain Failures** | Lock file with exact versions and hashes, `pip install --require-hashes`, pip-audit and an SBOM (CycloneDX) in CI, Dependabot, GitHub Actions pinned to commit SHAs, workflow token read-only | `requirements.lock`, `.github/` | `test_a03_supply_chain.py` |
| **A04 Cryptographic Failures** | Passwords with Argon2id. Shipping address encrypted with AES-256-GCM, with the order id as associated data (a ciphertext copied to another row does not decrypt). Secrets only from the environment | `crypto.py` | `test_a04_crypto.py` |
| **A05 Injection** | Bound parameters in every query, LIKE wildcards escaped, ORDER BY only from an allowlist, strict input schemas | `db.py`, `app.py` | `test_a05_injection.py` |
| **A06 Insecure Design** | Threat model written before the code. Refund rules on the server (positive, never above what is left), idempotency key, check and update in one transaction (parallel refunds tested), rate limit, body size limit | `docs/threat-model.md`, `db.py` | `test_a06_insecure_design.py` |
| **A07 Authentication Failures** | Password policy by length and a common-password list (NIST 800-63B), same error and same time for unknown user and wrong password, throttle per account and source IP (so an attacker cannot lock the real user out), a higher per-account limit with an alert for distributed attacks, and a per-IP limit, short JWT with algorithm, issuer, audience and expiry checked | `passwords.py`, `crypto.py`, `app.py` | `test_a07_authentication.py` |
| **A08 Software or Data Integrity Failures** | Webhook only trusted with a valid HMAC signature, a recent timestamp and an event id not seen before. JSON into a strict schema, nothing deserialized from pickle or similar | `webhooks.py` | `test_a08_integrity.py` |
| **A09 Security Logging & Alerting Failures** | JSON audit log for login, access denied, blocked URL, webhook and refund, with request id; sensitive fields masked; an alert rule for many login failures from one IP | `audit.py` | `test_a09_logging_alerting.py` |
| **A10 Mishandling of Exceptional Conditions** | Generic error with request id and no stack trace; validation errors do not echo the input; an error while checking identity denies access; if the payment provider fails, the refund is rolled back | `app.py`, `db.py` | `test_a10_exceptional_conditions.py` |

## Run it

```bash
pip install -e ".[dev]"
uvicorn secureapi.app:app_factory --factory --no-server-header   # dev mode generates throwaway keys
```

Production mode needs the secrets:

```bash
export APP_ENV=prod JWT_SECRET=... ENCRYPTION_KEY=$(python -c "import base64,os;print(base64.b64encode(os.urandom(32)).decode())") \
       WEBHOOK_SECRET=... CORS_ORIGINS=https://shop.example IMAGE_HOSTS=images.example.com
docker build -t owasp-top10-api . && docker run -p 8000:8000 --env-file .env owasp-top10-api
```

## Tests and checks

```bash
pytest -q                                   # one file per category, 79 tests
ruff check .                                # includes the flake8-bandit (S) rules
bandit -q -r src                            # static security analysis
pip-audit --strict -r requirements.lock     # known vulnerabilities in dependencies
```

To update dependencies: change `pyproject.toml` and regenerate the lock (command in the first line of `requirements.lock`).

## Quality and security pipeline

Every change goes `dev` → `homolog` → `main` through pull requests, and the same checks run on each step (details in [CONTRIBUTING.md](CONTRIBUTING.md)):

- **Code standards:** ruff lint and format, tests with at least 85% coverage. On top of that, dependencies are installed from the hashed lock file and bandit runs on every build.
- **Secrets:** gitleaks on the whole git history, plus GitHub secret scanning with push protection.
- **SAST:** CodeQL (`security-extended`) and Semgrep with rules pinned to a commit; high severity findings fail the build, everything else goes to the Security tab.
- **Dependencies (SCA):** pip-audit, Dependabot alerts and updates, and dependency review on pull requests, which also blocks GPL/AGPL licenses.
- **Containers:** hadolint, an SBOM per image (Syft, SPDX) and Grype, which fails on high or critical vulnerabilities that have a fix. Images run as a non-root user.
- **Supply chain:** every GitHub Action pinned to a commit SHA, read-only workflow tokens by default, OpenSSF Scorecard every week.
- **Before the commit:** the same checks with pre-commit (`pip install pre-commit && pre-commit install`).

How to report a vulnerability: [SECURITY.md](SECURITY.md).

## Decisions

- I used SQLite with plain SQL on purpose, to make visible where injection happens and how bound parameters and allowlists solve it. With an ORM the idea is the same, but it is easier to miss in the raw query that someone writes later.
- The authorization check is in the query (`WHERE id = ? AND owner_id = ?`) and not in an `if` after loading the record. This way there is no path that loads someone else's data by mistake.
- For SSRF, checking the URL is not enough: the name can resolve to another address between the check and the request (DNS rebinding). That is why the connection goes to the IP that was checked, with SNI and Host set to the original name.
- The rate limiter is in memory, which works for one process. With more than one replica the same logic goes to Redis.
- The role in the token is ignored; the API reads it from the database on each request. A token issued before a permission change does not keep the old permission.

## Roadmap

- MFA (TOTP) and token revocation.
- Breached-password check with the Have I Been Pwned range API instead of the local list.
- Rate limiter and audit log shipping to Redis and a SIEM.
- DAST with OWASP ZAP against the running container in CI.
