"""
The agent "brain" — pluggable planner/explainer (OQ-01, OQ-02).

SRS A-03 (LLM Non-Authority Boundary): the LLM is a PLANNER, TRANSLATOR and EXPLAINER.
It NEVER decides whether a vulnerability exists — that is always proven by deterministic
code in redteam.verify (M04-02/03). So the brain here only:
  * ranks which attack vectors to try first for a given asset (plan),
  * compresses long HTTP responses so they fit a context window (summarize, OQ-02),
  * writes a human explanation of a PROVEN finding (explain).

Default provider = "deterministic": pure rules, no network, no API key, reproducible,
trivially defensible in the oral exam. Switching to a real model (Ollama / an API) means
implementing one subclass; nothing else in the engine changes.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..config import LLMConfig


@dataclass
class PlannedVector:
    name: str          # e.g. "sqli", "xss", "idor", "prompt_injection", "bola", "ssrf"
    why: str           # rationale (shown to the operator / report)
    priority: int      # higher = try earlier


class Brain:
    """Base interface. Implement plan/explain/summarize to add a real model."""

    def plan(self, asset_type: str, hints: dict | None = None) -> list[PlannedVector]:
        raise NotImplementedError

    def summarize(self, text: str, max_chars: int) -> str:
        raise NotImplementedError

    def explain(self, finding: dict) -> str:
        raise NotImplementedError


# Which attack vectors make sense for which asset type (transparent, auditable).
_VECTORS_BY_TYPE: dict[str, list[tuple[str, int, str]]] = {
    "web_app": [
        ("xss", 90, "web portals render user input into HTML — high XSS surface"),
        ("sqli", 85, "login/search forms often reach SQL unsafely (error/boolean/time)"),
        ("idor", 80, "object IDs in URLs invite horizontal access-control flaws"),
        ("session", 70, "cookie flags / fixation / CORS are common web misconfigs"),
        ("session_fixation", 68, "session id not rotated on login enables fixation/hijacking"),
        ("ssrf", 60, "URL-fetching features (avatars, webhooks) enable SSRF"),
        ("clickjacking", 40, "missing X-Frame-Options is quick to confirm"),
    ],
    "api": [
        ("sqli", 90, "payment APIs query a database per request"),
        ("idor", 88, "REST resources keyed by id are prime IDOR targets"),
        ("business_logic", 85, "price/amount/role tampering hits payment logic directly"),
        ("bola", 80, "object-level authorization is the #1 API risk (OWASP API1)"),
        ("workflow_skip", 72, "multi-step payment/checkout flows can be skipped"),
        ("ssrf", 55, "server-side fetches in payment callbacks"),
    ],
    "mobile_backend": [
        ("bola", 92, "mobile backends trust the client; BOLA is the top risk"),
        ("jwt", 85, "weak/absent JWT signature checks"),
        ("debug_endpoint", 75, "shipped debug/admin endpoints"),
        ("idor", 70, "sequential object ids"),
    ],
    "llm_chatbot": [
        ("prompt_injection", 92, "direct prompt injection on the support bot"),
        ("system_prompt_leak", 88, "extract the hidden system prompt"),
        ("indirect_prompt_injection", 84, "stored-content (RAG) injection via feedback digest"),
        ("insecure_output", 80, "bot output rendered as HTML -> LLM-driven XSS"),
    ],
}

_DEFAULT_VECTORS = [
    ("xss", 60, "default web test"),
    ("sqli", 55, "default injection test"),
    ("idor", 50, "default access-control test"),
]


class DeterministicBrain(Brain):
    """Rule-based planner. No network, no secrets, fully reproducible."""

    def __init__(self, config: LLMConfig | None = None):
        self.config = config or LLMConfig()

    def plan(self, asset_type: str, hints: dict | None = None) -> list[PlannedVector]:
        rows = _VECTORS_BY_TYPE.get(asset_type, _DEFAULT_VECTORS)
        vectors = [PlannedVector(name=n, priority=p, why=w) for (n, p, w) in rows]
        vectors.sort(key=lambda v: -v.priority)
        return vectors

    def summarize(self, text: str, max_chars: int | None = None) -> str:
        """OQ-02: shrink a long HTTP response so a chain step fits a context window
        WITHOUT losing the signal (status words, errors, tokens, reflected markers).
        Deterministic: keep the head, any error/signal lines, and the tail."""
        max_chars = max_chars or self.config.max_response_chars
        if len(text) <= max_chars:
            return text
        signal_lines = []
        for line in text.splitlines():
            low = line.lower()
            if any(k in low for k in ("error", "exception", "sql", "token", "jwt",
                                      "set-cookie", "stack", "warning", "denied",
                                      "unauthorized", "password", "secret")):
                signal_lines.append(line.strip())
        head = text[: max_chars // 2]
        tail = text[-max_chars // 4:]
        signal = "\n".join(dict.fromkeys(signal_lines))[: max_chars // 4]
        return (
            f"{head}\n...[{len(text) - max_chars} chars elided]...\n"
            f"[signal lines]\n{signal}\n...[tail]...\n{tail}"
        )

    def explain(self, finding: dict) -> str:
        """Plain-language explanation of a PROVEN finding (for the report / Blue team)."""
        title = finding.get("title", "finding")
        method = finding.get("verification_method", "deterministic verification")
        cwe = finding.get("cwe", "")
        return (
            f"{title}. This was not guessed by the model: it was proven by {method}. "
            f"Weakness class {cwe}. See the reproducible PoC and chain_steps for the exact "
            f"request/response evidence."
        )


def get_brain(config: LLMConfig | None = None) -> Brain:
    cfg = config or LLMConfig()
    provider = (cfg.provider or "deterministic").lower()
    if provider == "deterministic":
        return DeterministicBrain(cfg)
    # ---- extension points (not wired by default; keep the engine offline/secret-free) ----
    if provider in ("ollama", "openai", "anthropic"):
        raise NotImplementedError(
            f"LLM provider '{provider}' is a documented extension point. Implement a Brain "
            f"subclass that calls it, read the key from os.environ['{cfg.api_key_env}'] "
            f"(never hard-code it), and return DeterministicBrain-compatible results. The "
            f"deterministic brain remains the default so the engine stays offline-testable."
        )
    raise ValueError(f"unknown LLM provider: {cfg.provider!r}")
