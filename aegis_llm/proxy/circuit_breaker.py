"""Async Circuit Breaker (CLOSED -> OPEN -> HALF_OPEN) for LLM upstream resilience."""

from __future__ import annotations

import time
from typing import Literal


class CircuitBreakerOpen(RuntimeError):
    """Raised when the upstream circuit breaker is open."""


class CircuitBreaker:
    def __init__(self, failure_threshold: int = 5, recovery_seconds: float = 20.0) -> None:
        self.failure_threshold = failure_threshold
        self.recovery_seconds = recovery_seconds
        self.failures = 0
        self.opened_at: float | None = None

    @property
    def state(self) -> Literal["CLOSED", "OPEN", "HALF_OPEN"]:
        if self.opened_at is None:
            return "CLOSED"
        if time.monotonic() - self.opened_at >= self.recovery_seconds:
            return "HALF_OPEN"
        return "OPEN"

    def allow_request(self) -> None:
        if self.state == "OPEN":
            raise CircuitBreakerOpen("Upstream LLM circuit breaker is OPEN due to consecutive failures.")

    def record_success(self) -> None:
        self.failures = 0
        self.opened_at = None

    def record_failure(self) -> None:
        self.failures += 1
        if self.failures >= self.failure_threshold:
            self.opened_at = time.monotonic()
