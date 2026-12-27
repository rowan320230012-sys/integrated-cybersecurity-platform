"""
M03-04 — Loop Prevention & Rate Governor  [P0].

Stops the agent from (a) looping forever, (b) hammering a lab target into a self-DoS,
and (c) wasting budget resending identical payloads. The SRS requires "max step budgets,
duplicate payload hashing, and request throttling so the agent never enters infinite
loops or accidentally DoS-crashes lab targets."

Three mechanisms:
  1. STEP BUDGET  — a hard cap on total requests per run. Exceeding it raises
     StepBudgetExceeded, which the orchestrator treats as "stop this run cleanly".
  2. DUPLICATE HASHING — every request has a signature (method+url+payload). We refuse
     to send the same signature more than `max_duplicate_payloads` times. This is what
     breaks reasoning loops where the brain keeps proposing the same failing payload.
  3. THROTTLE — a minimum interval between requests (0 in tests, small on a real lab).
"""

from __future__ import annotations

import hashlib
import threading
import time
from dataclasses import dataclass, field

from ..config import GovernorConfig


class StepBudgetExceeded(Exception):
    """Raised when the per-run request budget is spent. Caught by the orchestrator."""


class DuplicateBlocked(Exception):
    """Raised when a payload signature has already been used up to its allowed count."""


@dataclass
class GovernorStats:
    requests_made: int = 0
    duplicates_blocked: int = 0
    throttle_sleep_total: float = 0.0


class RateGovernor:
    def __init__(self, config: GovernorConfig | None = None, sleep=time.sleep,
                 clock=time.monotonic):
        self.config = config or GovernorConfig()
        self._sleep = sleep
        self._clock = clock
        self._lock = threading.Lock()
        self._seen: dict[str, int] = {}
        self._last_request_at: float | None = None
        self.stats = GovernorStats()

    @staticmethod
    def signature(method: str, url: str, payload: str | bytes | None = None) -> str:
        h = hashlib.sha256()
        h.update(method.upper().encode())
        h.update(b"\x00")
        h.update(url.encode())
        h.update(b"\x00")
        if payload is not None:
            h.update(payload if isinstance(payload, bytes) else str(payload).encode())
        return h.hexdigest()

    def before_request(self, method: str, url: str, payload=None) -> str:
        """Call once before every outbound request. Returns the signature.

        Raises StepBudgetExceeded or DuplicateBlocked to stop unsafe/pointless traffic.
        """
        with self._lock:
            if self.stats.requests_made >= self.config.max_steps:
                raise StepBudgetExceeded(
                    f"step budget of {self.config.max_steps} requests reached"
                )
            sig = self.signature(method, url, payload)
            used = self._seen.get(sig, 0)
            if used > self.config.max_duplicate_payloads:
                self.stats.duplicates_blocked += 1
                raise DuplicateBlocked(
                    f"payload already sent {used} time(s) (limit "
                    f"{self.config.max_duplicate_payloads}); refusing to loop"
                )
            # throttle
            if self.config.min_interval_seconds > 0 and self._last_request_at is not None:
                elapsed = self._clock() - self._last_request_at
                wait = self.config.min_interval_seconds - elapsed
                if wait > 0:
                    self._sleep(wait)
                    self.stats.throttle_sleep_total += wait
            self._seen[sig] = used + 1
            self._last_request_at = self._clock()
            self.stats.requests_made += 1
            return sig

    def remaining_budget(self) -> int:
        return max(0, self.config.max_steps - self.stats.requests_made)
