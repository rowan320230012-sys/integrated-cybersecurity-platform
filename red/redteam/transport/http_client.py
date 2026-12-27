"""
The allowlist-enforced HTTP transport. EVERY attack module talks to targets only
through this class, so the allowlist (M04-01), exercise tagging (M01-03) and the rate
governor (M03-04) are enforced in exactly one place that cannot be bypassed.

Order of enforcement for each request (defend this in the oral exam):
  1. assert_url_allowed(url)      -> blocks before any socket opens (fail-closed)
  2. governor.before_request()    -> budget + duplicate + throttle
  3. attach exercise tag headers  -> X-Exercise-Run-ID / X-Attack-Stage
  4. send, then fold Set-Cookie back into the session memory (state carries forward)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import requests

from ..agent.governor import RateGovernor, StepBudgetExceeded, DuplicateBlocked
from ..agent.session import SessionMemory
from ..config import GovernorConfig
from ..safety.allowlist import assert_url_allowed
from .tagging import tag_headers


@dataclass
class HttpResult:
    status: int
    url: str
    method: str
    headers: dict[str, str]
    text: str
    elapsed_ms: float
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: Any = None
    blocked: bool = False          # True if the governor refused to send (duplicate)
    waf_signal: bool = False       # True on 403/429 (WAF / rate-limit)

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 400


class Transport:
    def __init__(
        self,
        run_id: str,
        governor: RateGovernor | None = None,
        memory: SessionMemory | None = None,
        requests_session: requests.Session | None = None,
        timeout: float = 10.0,
    ):
        self.run_id = run_id
        self.governor = governor or RateGovernor(GovernorConfig())
        self.memory = memory
        self._session = requests_session or requests.Session()
        self.timeout = timeout
        self.waf_hits = 0

    def request(
        self,
        method: str,
        url: str,
        stage: str = "exploitation",
        *,
        params: dict | None = None,
        data: Any = None,
        json: Any = None,
        headers: dict | None = None,
        dedupe_payload: str | None = None,
        follow_redirects: bool = True,
    ) -> HttpResult:
        # 1. ALLOWLIST — raises AllowlistViolation if the target is out of scope.
        assert_url_allowed(url)

        # 2. GOVERNOR — budget / duplicate / throttle. Signature includes the payload
        #    so "same request, different payload" is not treated as a duplicate.
        payload_sig = dedupe_payload if dedupe_payload is not None else _body_repr(params, data, json)
        try:
            self.governor.before_request(method, url, payload_sig)
        except DuplicateBlocked:
            return HttpResult(
                status=0, url=url, method=method.upper(), headers={}, text="",
                elapsed_ms=0.0, blocked=True,
            )
        # StepBudgetExceeded is intentionally NOT caught here — it propagates up to the
        # orchestrator, which stops the run cleanly.

        # 3. TAGS
        req_headers = dict(headers or {})
        req_headers.update(tag_headers(self.run_id, stage))
        # carry session cookies forward
        if self.memory and self.memory.cookies:
            cookie_hdr = "; ".join(f"{k}={v}" for k, v in self.memory.cookies.items())
            req_headers.setdefault("Cookie", cookie_hdr)

        # 4. SEND
        resp = self._session.request(
            method=method.upper(), url=url, params=params, data=data, json=json,
            headers=req_headers, timeout=self.timeout, allow_redirects=follow_redirects,
        )
        elapsed_ms = resp.elapsed.total_seconds() * 1000.0

        # fold Set-Cookie back into memory so state carries across the chain
        if self.memory and resp.cookies:
            self.memory.update_cookies({c.name: c.value for c in resp.cookies})

        waf = resp.status_code in (403, 429)
        if waf:
            self.waf_hits += 1

        return HttpResult(
            status=resp.status_code,
            url=url,
            method=method.upper(),
            headers={k: v for k, v in resp.headers.items()},
            text=resp.text,
            elapsed_ms=elapsed_ms,
            request_headers=req_headers,
            request_body=json if json is not None else data,
            waf_signal=waf,
        )

    def get(self, url: str, stage: str = "recon", **kw) -> HttpResult:
        return self.request("GET", url, stage, **kw)

    def post(self, url: str, stage: str = "exploitation", **kw) -> HttpResult:
        return self.request("POST", url, stage, **kw)


def _body_repr(params, data, json_body) -> str:
    parts = []
    for label, val in (("p", params), ("d", data), ("j", json_body)):
        if val is not None:
            parts.append(f"{label}={val!r}")
    return "|".join(parts)
