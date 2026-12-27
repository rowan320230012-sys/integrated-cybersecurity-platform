"""
M03-01 — Persistent Session & Memory Store  [P0].

Keeps the state an attack chain needs ACROSS requests and across the links of a chain:
cookies, JWTs, CSRF tokens, discovered endpoints, extracted secrets, and the payloads
that already failed (so the brain learns instead of repeating them — see OQ-02).

This is "its own data store" (SRS standalone requirement): it serialises to a JSON file
under red/out/ so a run can be inspected, replayed, and shown in the Workspace page.

Why this matters for chaining (M03-03): link 2 of a chain often needs a token or an
endpoint discovered in link 1 (e.g. a leaked API path -> SSRF, or a stolen session
cookie -> account takeover). The memory store is what carries that forward.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + \
        f"{datetime.now(timezone.utc).microsecond // 1000:03d}Z"


@dataclass
class Endpoint:
    method: str
    url: str
    note: str = ""
    source_step: int = 0


@dataclass
class SessionMemory:
    """All state for one exercise run."""
    run_id: str
    target_asset_id: str | None = None
    cookies: dict[str, str] = field(default_factory=dict)
    jwts: dict[str, str] = field(default_factory=dict)       # label -> token
    csrf_tokens: dict[str, str] = field(default_factory=dict)
    discovered_endpoints: list[Endpoint] = field(default_factory=list)
    extracted_secrets: dict[str, str] = field(default_factory=dict)  # e.g. leaked system prompt
    failed_payloads: list[str] = field(default_factory=list)         # signatures that failed
    notes: list[str] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    # -- cookies / tokens ---------------------------------------------------
    def update_cookies(self, cookies: dict[str, str]) -> None:
        with self._lock:
            self.cookies.update({k: v for k, v in cookies.items() if v is not None})

    def set_jwt(self, label: str, token: str) -> None:
        with self._lock:
            self.jwts[label] = token

    def set_csrf(self, label: str, token: str) -> None:
        with self._lock:
            self.csrf_tokens[label] = token

    def remember_secret(self, label: str, value: str) -> None:
        with self._lock:
            self.extracted_secrets[label] = value

    # -- discovery ----------------------------------------------------------
    def add_endpoint(self, method: str, url: str, note: str = "", step: int = 0) -> None:
        with self._lock:
            for e in self.discovered_endpoints:
                if e.method == method.upper() and e.url == url:
                    return
            self.discovered_endpoints.append(
                Endpoint(method=method.upper(), url=url, note=note, source_step=step)
            )

    def note(self, text: str) -> None:
        with self._lock:
            self.notes.append(f"[{_utc_now()}] {text}")

    def mark_failed(self, signature: str) -> None:
        with self._lock:
            if signature not in self.failed_payloads:
                self.failed_payloads.append(signature)

    def has_failed(self, signature: str) -> bool:
        return signature in self.failed_payloads

    # -- persistence --------------------------------------------------------
    def to_dict(self) -> dict:
        return {
            "run_id": self.run_id,
            "target_asset_id": self.target_asset_id,
            "cookies": dict(self.cookies),
            "jwts": dict(self.jwts),
            "csrf_tokens": dict(self.csrf_tokens),
            "discovered_endpoints": [asdict(e) for e in self.discovered_endpoints],
            "extracted_secrets": dict(self.extracted_secrets),
            "failed_payloads": list(self.failed_payloads),
            "notes": list(self.notes),
        }

    def save(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")
        return path
