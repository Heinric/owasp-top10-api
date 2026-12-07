"""The API. Each route says which OWASP Top 10:2025 controls it applies.

Run: `uvicorn secureapi.app:app --no-server-header` (see README).
"""

import logging
import uuid
from collections.abc import Callable
from typing import Annotated, Literal

import httpx
import jwt
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import passwords, ssrf, webhooks
from .audit import Audit
from .config import Settings, load_settings
from .crypto import FieldCipher, decode_token, hash_password, issue_token, verify_password
from .db import Database
from .ratelimit import RateLimiter

log = logging.getLogger("secureapi")

SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Resource-Policy": "same-origin",
}

BEARER = "bearer"  # OAuth 2 token type name
EMAIL = r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$"


class StrictModel(BaseModel):
    # unknown fields are an error, so a client cannot set owner_id or role (mass assignment)
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class RegisterIn(StrictModel):
    email: str = Field(pattern=EMAIL, max_length=254)
    password: str = Field(min_length=1, max_length=256)


class LoginIn(StrictModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=256)


class OrderIn(StrictModel):
    item: str = Field(min_length=1, max_length=100)
    total_cents: int = Field(gt=0, le=10_000_000)
    address: str = Field(min_length=1, max_length=300)


class RefundIn(StrictModel):
    amount_cents: int = Field(gt=0, le=10_000_000)


class ImageIn(StrictModel):
    url: str = Field(max_length=2048)


class PaymentEvent(StrictModel):
    id: str = Field(min_length=1, max_length=100)
    type: Literal["payment.succeeded", "payment.refunded"]
    order_id: str = Field(max_length=100)
    amount_cents: int = Field(gt=0)


class GatewayError(RuntimeError):
    pass


def offline_gateway(order_id: str, amount_cents: int) -> None:
    """Stand-in for the payment provider. A real one is called with a timeout and raises on failure."""


class BodySizeLimit:
    """A10 / A06: requests above the limit are rejected before the body is read into memory."""

    def __init__(self, app, max_bytes: int) -> None:
        self.app, self.max_bytes = app, max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        length = dict(scope.get("headers") or []).get(b"content-length")
        if length is not None and (not length.isdigit() or int(length) > self.max_bytes):
            return await JSONResponse({"error": "request_too_large"}, status_code=413)(scope, receive, send)
        seen = 0

        async def limited():
            nonlocal seen
            message = await receive()
            seen += len(message.get("body", b""))
            if seen > self.max_bytes:
                raise HTTPException(413, "request_too_large")
            return message

        return await self.app(scope, limited, send)


def create_app(
    settings: Settings | None = None,
    db: Database | None = None,
    gateway: Callable[[str, int], None] = offline_gateway,
    resolver: Callable[[str], list[str]] = ssrf.default_resolver,
    image_transport: httpx.BaseTransport | None = None,
) -> FastAPI:
    settings = settings or load_settings()
    db = db or Database(settings.database_path)
    cipher = FieldCipher(settings.encryption_key)
    audit = Audit()
    # A lock per account alone lets anyone lock a victim out by typing wrong passwords (denial of service).
    # So the tight limit is per account *and* source IP; the per-account limit is much higher and only
    # stops a distributed attack, and the per-IP limit stops one source spraying many accounts.
    login_by_account_ip = RateLimiter(limit=5, window_seconds=900)
    login_by_account = RateLimiter(limit=50, window_seconds=900)
    login_by_ip = RateLimiter(limit=20, window_seconds=900)
    refunds_by_user = RateLimiter(limit=5, window_seconds=60)

    # A02: no interactive docs or schema in production
    app = FastAPI(
        title="secureapi",
        docs_url=None if settings.is_prod else "/docs",
        redoc_url=None,
        openapi_url=None if settings.is_prod else "/openapi.json",
    )
    app.state.db, app.state.audit, app.state.settings = db, audit, settings

    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST"],
            allow_headers=["Authorization", "Content-Type", "Idempotency-Key"],
        )

    @app.middleware("http")
    async def request_context(request: Request, call_next):
        request.state.request_id = str(uuid.uuid4())
        response = await call_next(request)
        response.headers.update(SECURITY_HEADERS)
        response.headers["X-Request-Id"] = request.state.request_id
        return response

    app.add_middleware(BodySizeLimit, max_bytes=settings.max_body_bytes)

    # A10: errors are handled on purpose. The client gets a short message and a request id;
    # details (stack trace, SQL, input values) stay in the server log.
    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        fields = [{"field": ".".join(str(p) for p in e["loc"][1:]), "problem": e["type"]} for e in exc.errors()]
        return JSONResponse(
            {"error": "invalid_request", "fields": fields, "request_id": getattr(request.state, "request_id", None)},
            status_code=422,
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        return JSONResponse(
            {"error": exc.detail, "request_id": getattr(request.state, "request_id", None)},
            status_code=exc.status_code,
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(Exception)
    async def unexpected_error(request: Request, exc: Exception):
        request_id = getattr(request.state, "request_id", None)
        log.exception("unhandled error request_id=%s", request_id)
        return JSONResponse(
            {"error": "internal_error", "request_id": request_id},
            status_code=500,
            headers={**SECURITY_HEADERS, "X-Request-Id": request_id or ""},
        )

    bearer = HTTPBearer(auto_error=False)

    def ctx(request: Request) -> dict:
        return {"request_id": request.state.request_id, "ip": request.client.host if request.client else None}

    # A01 + A07: one dependency decides who the caller is; any doubt means "not authenticated" (fail closed).
    def current_user(request: Request, creds: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]) -> dict:
        if creds is None:
            raise HTTPException(401, "authentication_required", headers={"WWW-Authenticate": "Bearer"})
        try:
            claims = decode_token(settings.jwt_secret, creds.credentials)
        except jwt.InvalidTokenError:
            audit.event("invalid_token", **ctx(request))
            raise HTTPException(401, "invalid_token", headers={"WWW-Authenticate": "Bearer"}) from None
        user = db.user_by_id(claims["sub"])
        if user is None:
            raise HTTPException(401, "invalid_token", headers={"WWW-Authenticate": "Bearer"})
        return dict(user)  # role comes from the database, not from the token

    def admin_user(request: Request, user: Annotated[dict, Depends(current_user)]) -> dict:
        if user["role"] != "admin":
            audit.event("access_denied", actor=user["id"], resource="admin", **ctx(request))
            raise HTTPException(403, "forbidden")
        return user

    User = Annotated[dict, Depends(current_user)]
    Admin = Annotated[dict, Depends(admin_user)]

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.post("/auth/register", status_code=202)
    def register(body: RegisterIn, request: Request) -> dict:
        issues = passwords.problems(body.password, body.email)
        if issues:
            raise HTTPException(400, {"code": "weak_password", "problems": issues})
        if db.user_by_email(body.email) is None:
            db.create_user(body.email, hash_password(body.password))
        audit.event("register", outcome="accepted", **ctx(request))
        # Same answer whether the email was new or not, so registration does not reveal accounts.
        return {"status": "accepted"}

    @app.post("/auth/login")
    def login(body: LoginIn, request: Request) -> dict:
        c = ctx(request)
        email = body.email.lower()
        pair_key, account_key, ip_key = f"acct-ip:{email}|{c['ip']}", f"acct:{email}", f"ip:{c['ip']}"
        limits = {
            "account_and_ip": (login_by_account_ip, pair_key),
            "account": (login_by_account, account_key),
            "ip": (login_by_ip, ip_key),
        }
        hit_limit = next((name for name, (limiter, key) in limits.items() if limiter.blocked(key)), None)
        if hit_limit:
            audit.event("login_throttled", limit=hit_limit, **c)
            raise HTTPException(429, "too_many_attempts", headers={"Retry-After": "900"})
        user = db.user_by_email(body.email)
        if not verify_password(user["password_hash"] if user else None, body.password):
            for limiter, key in limits.values():
                limiter.hit(key)
            audit.event("login_failed", **c)
            if login_by_account.blocked(account_key):
                audit.event("account_under_attack", outcome="alert", target=f"user:{email}", **c)
            raise HTTPException(401, "invalid_email_or_password")
        login_by_account_ip.reset(pair_key)
        audit.event("login_ok", actor=user["id"], outcome="allowed", **c)
        token = issue_token(settings.jwt_secret, user["id"], user["role"], settings.token_minutes)
        return {"access_token": token, "token_type": BEARER, "expires_in": settings.token_minutes * 60}

    @app.get("/me")
    def me(user: User) -> dict:
        return {"id": user["id"], "email": user["email"], "role": user["role"]}

    @app.post("/orders", status_code=201)
    def create_order(body: OrderIn, user: User) -> dict:
        order_id = db.create_order(
            user["id"], body.item, body.total_cents, lambda oid: cipher.encrypt(body.address, oid)
        )
        return {"id": order_id}

    def public(order) -> dict:
        return {
            "id": order["id"],
            "item": order["item"],
            "total_cents": order["total_cents"],
            "refunded_cents": order["refunded_cents"],
            "created_at": order["created_at"],
        }

    @app.get("/orders")
    def list_orders(
        user: User,
        item: Annotated[str | None, Query(max_length=100)] = None,
        sort: Literal["created_at", "total", "item"] = "created_at",
        desc: bool = True,
        limit: Annotated[int, Query(ge=1, le=100)] = 20,
    ) -> list[dict]:
        return [public(o) for o in db.search_orders(user["id"], item, sort, desc, limit)]

    @app.get("/orders/{order_id}")
    def get_order(order_id: str, user: User, request: Request) -> dict:
        order = db.order_for_owner(order_id, user["id"])
        if order is None:
            if db.query("SELECT 1 FROM orders WHERE id = ?", (order_id,)):
                audit.event("access_denied", actor=user["id"], resource=f"order:{order_id}", **ctx(request))
            raise HTTPException(404, "not_found")  # same answer for "not yours" and "does not exist"
        return {**public(order), "address": cipher.decrypt(order["address_enc"], order["id"])}

    @app.post("/orders/{order_id}/refunds", status_code=201)
    def refund(
        order_id: str,
        body: RefundIn,
        user: User,
        request: Request,
        idempotency_key: Annotated[str, Header(min_length=8, max_length=64)],
    ) -> dict:
        key = f"refund:{user['id']}"
        if refunds_by_user.blocked(key):
            raise HTTPException(429, "too_many_refunds", headers={"Retry-After": "60"})
        refunds_by_user.hit(key)

        def charge(oid: str, amount: int) -> None:
            try:
                gateway(oid, amount)
            except Exception as exc:  # any provider failure rolls the refund back
                raise GatewayError(str(exc)) from exc

        try:
            result = db.refund(order_id, user["id"], body.amount_cents, idempotency_key, charge)
        except LookupError:
            raise HTTPException(404, "not_found") from None
        except ValueError:
            raise HTTPException(409, "amount_above_refundable") from None
        except GatewayError:
            audit.event(
                "refund_failed", actor=user["id"], resource=f"order:{order_id}", outcome="error", **ctx(request)
            )
            raise HTTPException(502, "payment_provider_unavailable_nothing_was_refunded") from None
        audit.event(
            "refund",
            actor=user["id"],
            resource=f"order:{order_id}",
            outcome="allowed",
            amount_cents=result["amount_cents"],
            replayed=result["replayed"],
            **ctx(request),
        )
        return result

    @app.post("/images/preview")
    def preview_image(body: ImageIn, user: User, request: Request) -> dict:
        try:
            content_type, size = ssrf.fetch_image(body.url, settings.image_hosts, resolver, image_transport)
        except ssrf.BlockedURL as exc:
            audit.event("url_blocked", actor=user["id"], reason=str(exc), **ctx(request))
            raise HTTPException(400, "url_not_allowed") from None
        except (httpx.HTTPError, OSError):
            raise HTTPException(502, "image_unavailable") from None
        return {"content_type": content_type, "bytes": size}

    @app.post("/webhooks/payments")
    async def payment_webhook(
        request: Request, signature: Annotated[str | None, Header(alias="X-Signature")] = None
    ) -> dict:
        body = await request.body()
        try:
            webhooks.verify(settings.webhook_secret, body, signature)
        except webhooks.InvalidSignature as exc:
            audit.event("webhook_rejected", reason=str(exc), **ctx(request))
            raise HTTPException(401, "invalid_signature") from None
        try:
            event = PaymentEvent.model_validate_json(body)
        except ValidationError:
            raise HTTPException(422, "invalid_payload") from None
        if not db.remember_webhook(event.id):
            return {"status": "duplicate"}
        audit.event("webhook_accepted", outcome="allowed", event_id=event.id, event_type=event.type, **ctx(request))
        return {"status": "processed"}

    @app.get("/admin/alerts")
    def alerts(_: Admin) -> list[dict]:
        return audit.alerts

    return app


def app_factory() -> FastAPI:
    """Entry point for uvicorn: `uvicorn secureapi.app:app_factory --factory`."""
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    return create_app()
