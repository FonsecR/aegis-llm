"""SIEM-ready JSON telemetry logger and bounded in-memory ring buffer for live observability."""

from __future__ import annotations

import logging
import sys
from collections import deque
from typing import Any

from aegis_llm.models import TelemetryEvent


class TelemetryStore:
    def __init__(self, max_events: int = 500) -> None:
        self._events: deque[TelemetryEvent] = deque(maxlen=max_events)
        self._logger = logging.getLogger("aegis_llm.siem")
        if not self._logger.handlers:
            handler = logging.StreamHandler(sys.stderr)
            handler.setFormatter(logging.Formatter("%(message)s"))
            self._logger.addHandler(handler)
            self._logger.propagate = False
            self._logger.setLevel(logging.INFO)

        self.total_requests = 0
        self.blocked_count = 0
        self.redacted_count = 0
        self.allowed_count = 0
        self._latency_sum = 0.0

    def record(self, event: TelemetryEvent) -> None:
        self._events.appendleft(event)
        if event.direction == "request":
            self.total_requests += 1
        if event.decision == "BLOCKED":
            self.blocked_count += 1
        elif event.decision == "REDACTED":
            self.redacted_count += 1
        elif event.decision == "ALLOW" and event.direction == "request":
            self.allowed_count += 1
        self._latency_sum += event.latency_ms
        # Emit SIEM-ready JSON line (payload is already sanitized)
        self._logger.info(event.model_dump_json())

    def recent(self, limit: int = 50) -> list[dict[str, Any]]:
        return [ev.model_dump() for ev in list(self._events)[:limit]]

    def metrics(self) -> dict[str, Any]:
        n = max(1, len(self._events))
        return {
            "total_requests": self.total_requests,
            "allowed": self.allowed_count,
            "redacted": self.redacted_count,
            "blocked": self.blocked_count,
            "avg_guardrail_latency_ms": round(self._latency_sum / n, 2),
            "events_buffered": len(self._events),
        }
