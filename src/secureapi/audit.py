"""Security audit log and alerts (A09 Security Logging & Alerting Failures).

- One JSON line per security event (login failure, access denied, blocked URL,
  bad webhook signature, refund), with time, request id, actor and source IP.
- Secrets never reach the log: known sensitive keys are masked.
- Logging alone does not stop an attack; an alert rule raises an `alert` event when
  the same source fails to log in too many times in a short window, which is what
  a SIEM or on-call rotation would page on.
"""

from __future__ import annotations

import json
import logging
import time
from collections import defaultdict, deque
from datetime import UTC, datetime

SENSITIVE = {"password", "token", "authorization", "secret", "address", "card", "cookie"}

logger = logging.getLogger("secureapi.audit")


def _mask(details: dict) -> dict:
    return {k: ("***" if any(s in k.lower() for s in SENSITIVE) else v) for k, v in details.items()}


class Audit:
    def __init__(self, alert_threshold: int = 10, window_seconds: int = 300) -> None:
        self.alert_threshold = alert_threshold
        self.window = window_seconds
        self._failures: dict[str, deque[float]] = defaultdict(deque)
        self.alerts: list[dict] = []

    def event(
        self,
        kind: str,
        *,
        request_id: str | None = None,
        actor: str | None = None,
        ip: str | None = None,
        outcome: str = "denied",
        **details,
    ) -> dict:
        record = {
            "ts": datetime.now(UTC).isoformat(),
            "event": kind,
            "outcome": outcome,
            "request_id": request_id,
            "actor": actor,
            "ip": ip,
            **_mask(details),
        }
        logger.info(json.dumps(record, default=str))
        if kind == "login_failed" and ip:
            self._track_failure(ip, record)
        return record

    def _track_failure(self, ip: str, record: dict) -> None:
        now = time.monotonic()
        q = self._failures[ip]
        q.append(now)
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) == self.alert_threshold:  # fire once when the threshold is crossed, not on every request
            alert = {
                "ts": record["ts"],
                "event": "alert",
                "rule": "login_failures_by_ip",
                "ip": ip,
                "count": len(q),
                "window_seconds": self.window,
            }
            self.alerts.append(alert)
            logger.warning(json.dumps(alert))
