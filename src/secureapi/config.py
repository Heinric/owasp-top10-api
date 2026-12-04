"""Settings (A02 Security Misconfiguration, A04 Cryptographic Failures).

Everything comes from the environment and is checked at startup. In production
the app refuses to start with missing or weak secrets instead of falling back
to a default; in development it generates throwaway keys and says so.
"""

from __future__ import annotations

import base64
import logging
import os
import secrets
from dataclasses import dataclass, field

log = logging.getLogger("secureapi")


class ConfigError(RuntimeError):
    pass


def _list(value: str | None) -> list[str]:
    return [v.strip() for v in (value or "").split(",") if v.strip()]


@dataclass(frozen=True)
class Settings:
    env: str = "dev"
    jwt_secret: str = ""
    encryption_key: bytes = b""
    webhook_secret: str = ""
    database_path: str = ":memory:"
    cors_origins: list[str] = field(default_factory=list)
    image_hosts: list[str] = field(default_factory=list)
    token_minutes: int = 15
    max_body_bytes: int = 64 * 1024

    @property
    def is_prod(self) -> bool:
        return self.env == "prod"


def load_settings(environ: dict[str, str] | None = None) -> Settings:
    env = dict(os.environ if environ is None else environ)
    mode = env.get("APP_ENV", "dev")
    if mode not in {"dev", "test", "prod"}:
        raise ConfigError(f"APP_ENV must be dev, test or prod, got {mode!r}")

    def secret(name: str, generate) -> str:
        value = env.get(name, "")
        if value:
            return value
        if mode == "prod":
            raise ConfigError(f"{name} is required in production")
        log.warning("%s not set, using a random value for this process (dev only)", name)
        return generate()

    jwt_secret = secret("JWT_SECRET", lambda: secrets.token_urlsafe(48))
    if len(jwt_secret) < 32:
        raise ConfigError("JWT_SECRET must have at least 32 characters")

    raw_key = secret("ENCRYPTION_KEY", lambda: base64.b64encode(secrets.token_bytes(32)).decode())
    try:
        key = base64.b64decode(raw_key, validate=True)
    except ValueError as exc:
        raise ConfigError("ENCRYPTION_KEY must be base64") from exc
    if len(key) != 32:
        raise ConfigError("ENCRYPTION_KEY must decode to 32 bytes (AES-256)")

    origins = _list(env.get("CORS_ORIGINS"))
    if mode == "prod" and ("*" in origins or any(o.startswith("http://") for o in origins)):
        raise ConfigError("CORS_ORIGINS in production must be explicit https origins")

    return Settings(
        env=mode,
        jwt_secret=jwt_secret,
        encryption_key=key,
        webhook_secret=secret("WEBHOOK_SECRET", lambda: secrets.token_urlsafe(32)),
        database_path=env.get("DATABASE_PATH", ":memory:"),
        cors_origins=origins,
        image_hosts=_list(env.get("IMAGE_HOSTS", "images.example.com")),
        token_minutes=int(env.get("TOKEN_MINUTES", "15")),
    )
