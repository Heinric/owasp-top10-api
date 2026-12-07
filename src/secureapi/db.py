"""Data access (A05 Injection, A06 Insecure Design).

- Every value goes in as a bound parameter, never through string formatting.
- What cannot be a parameter (column names in ORDER BY) comes from an allowlist.
- LIKE wildcards typed by the user are escaped, so `%` does not mean "everything".
- The refund check-and-update runs inside one write transaction, so two parallel
  requests cannot refund the same money twice.
"""

from __future__ import annotations

import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('customer', 'admin'))
);
CREATE TABLE IF NOT EXISTS orders (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL REFERENCES users(id),
    item TEXT NOT NULL,
    total_cents INTEGER NOT NULL CHECK (total_cents > 0),
    refunded_cents INTEGER NOT NULL DEFAULT 0 CHECK (refunded_cents >= 0 AND refunded_cents <= total_cents),
    address_enc BLOB NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS refunds (
    id TEXT PRIMARY KEY,
    order_id TEXT NOT NULL REFERENCES orders(id),
    amount_cents INTEGER NOT NULL CHECK (amount_cents > 0),
    idempotency_key TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (order_id, idempotency_key)
);
CREATE TABLE IF NOT EXISTS webhook_events (
    id TEXT PRIMARY KEY,
    received_at TEXT NOT NULL
);
"""

SORTABLE = {"created_at": "created_at", "total": "total_cents", "item": "item"}


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class Database:
    def __init__(self, path: str = ":memory:") -> None:
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.executescript(SCHEMA)
        self._lock = threading.Lock()

    @contextmanager
    def transaction(self):
        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                yield self.conn
            except BaseException:
                self.conn.execute("ROLLBACK")
                raise
            self.conn.execute("COMMIT")

    def query(self, sql: str, params: tuple | dict = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self.conn.execute(sql, params).fetchall()

    # users
    def create_user(self, email: str, password_hash: str, role: str = "customer") -> str:
        user_id = str(uuid.uuid4())
        with self.transaction() as c:
            c.execute(
                "INSERT INTO users (id, email, password_hash, role) VALUES (?, ?, ?, ?)",
                (user_id, email.lower(), password_hash, role),
            )
        return user_id

    def user_by_email(self, email: str) -> sqlite3.Row | None:
        rows = self.query("SELECT * FROM users WHERE email = ?", (email.lower(),))
        return rows[0] if rows else None

    def user_by_id(self, user_id: str) -> sqlite3.Row | None:
        rows = self.query("SELECT id, email, role FROM users WHERE id = ?", (user_id,))
        return rows[0] if rows else None

    # orders: every read takes the owner, so there is no query that can return someone else's order
    def create_order(self, owner_id: str, item: str, total_cents: int, encrypt) -> str:
        order_id = str(uuid.uuid4())
        with self.transaction() as c:
            c.execute(
                "INSERT INTO orders (id, owner_id, item, total_cents, address_enc, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (order_id, owner_id, item, total_cents, encrypt(order_id), _now()),
            )
        return order_id

    def order_for_owner(self, order_id: str, owner_id: str) -> sqlite3.Row | None:
        rows = self.query("SELECT * FROM orders WHERE id = ? AND owner_id = ?", (order_id, owner_id))
        return rows[0] if rows else None

    def search_orders(self, owner_id: str, item: str | None, sort: str, desc: bool, limit: int) -> list[sqlite3.Row]:
        column = SORTABLE[sort]  # KeyError for anything not in the allowlist; the API validates first
        sql = "SELECT * FROM orders WHERE owner_id = ?"
        params: list = [owner_id]
        if item:
            sql += " AND item LIKE ? ESCAPE '\\'"
            params.append(f"%{_escape_like(item)}%")
        sql += f" ORDER BY {column} {'DESC' if desc else 'ASC'} LIMIT ?"
        params.append(limit)
        return self.query(sql, tuple(params))

    def refund(self, order_id: str, owner_id: str, amount_cents: int, idempotency_key: str, charge) -> dict:
        """Business rules live here, not in the client: positive amount, never above what is left,
        same idempotency key returns the first result. `charge` talks to the payment provider;
        if it fails, the transaction rolls back and nothing is recorded."""
        with self.transaction() as c:
            order = c.execute("SELECT * FROM orders WHERE id = ? AND owner_id = ?", (order_id, owner_id)).fetchone()
            if order is None:
                raise LookupError("order not found")
            previous = c.execute(
                "SELECT * FROM refunds WHERE order_id = ? AND idempotency_key = ?", (order_id, idempotency_key)
            ).fetchone()
            if previous is not None:
                return {"refund_id": previous["id"], "amount_cents": previous["amount_cents"], "replayed": True}
            if amount_cents > order["total_cents"] - order["refunded_cents"]:
                raise ValueError("amount is above what can still be refunded")
            charge(order_id, amount_cents)
            refund_id = str(uuid.uuid4())
            c.execute(
                "INSERT INTO refunds (id, order_id, amount_cents, idempotency_key, created_at) VALUES (?, ?, ?, ?, ?)",
                (refund_id, order_id, amount_cents, idempotency_key, _now()),
            )
            c.execute("UPDATE orders SET refunded_cents = refunded_cents + ? WHERE id = ?", (amount_cents, order_id))
        return {"refund_id": refund_id, "amount_cents": amount_cents, "replayed": False}

    def remember_webhook(self, event_id: str) -> bool:
        """True the first time an event id is seen, False for a replay."""
        try:
            with self.transaction() as c:
                c.execute("INSERT INTO webhook_events (id, received_at) VALUES (?, ?)", (event_id, _now()))
            return True
        except sqlite3.IntegrityError:
            return False
