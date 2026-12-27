"""Tests for M03-04 — loop prevention & rate governor."""

import pytest

from redteam.agent.governor import (
    RateGovernor,
    StepBudgetExceeded,
    DuplicateBlocked,
)
from redteam.config import GovernorConfig


def test_step_budget_enforced():
    g = RateGovernor(GovernorConfig(max_steps=3))
    for i in range(3):
        g.before_request("GET", f"http://127.0.0.1/{i}")  # distinct urls
    with pytest.raises(StepBudgetExceeded):
        g.before_request("GET", "http://127.0.0.1/4")
    assert g.stats.requests_made == 3


def test_duplicate_payload_blocked():
    g = RateGovernor(GovernorConfig(max_steps=100, max_duplicate_payloads=0))
    g.before_request("POST", "http://127.0.0.1/x", payload="a=1")   # first ok
    with pytest.raises(DuplicateBlocked):
        g.before_request("POST", "http://127.0.0.1/x", payload="a=1")  # identical -> blocked
    # different payload to same url is fine
    g.before_request("POST", "http://127.0.0.1/x", payload="a=2")
    assert g.stats.duplicates_blocked == 1


def test_throttle_sleeps(monkeypatch):
    slept = []
    t = {"now": 0.0}
    g = RateGovernor(
        GovernorConfig(max_steps=10, min_interval_seconds=0.5),
        sleep=lambda s: slept.append(s),
        clock=lambda: t["now"],
    )
    g.before_request("GET", "http://127.0.0.1/a")   # first: no wait
    # no time has passed -> must wait ~0.5s before the second
    g.before_request("GET", "http://127.0.0.1/b")
    assert slept and abs(slept[0] - 0.5) < 1e-9
