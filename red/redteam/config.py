"""
Central configuration for the Red engine.

NOTE: nothing here can WIDEN the allowlist. The allowlist lives in
redteam.safety.allowlist as hard-coded constants and is deliberately not referenced
from any editable config. Everything here is about pacing/limits (which can only make
the engine *safer*, e.g. smaller budgets) and local file locations.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

# Project roots
RED_ROOT = Path(__file__).resolve().parent.parent          # .../red
FIXTURES_DIR = RED_ROOT / "fixtures"
OUT_DIR = RED_ROOT / "out"
DEFAULT_ASSETS_FILE = FIXTURES_DIR / "assets.json"


@dataclass
class GovernorConfig:
    """M03-04 — loop prevention and rate limiting."""
    max_steps: int = 200              # hard cap on total requests in one run
    max_duplicate_payloads: int = 0   # 0 = never resend an identical payload to the same place
    min_interval_seconds: float = 0.0 # throttle between requests (0 in tests, >0 on real labs)
    max_chain_depth: int = 8          # max links in a single attack chain


@dataclass
class LLMConfig:
    """OQ-01 — which brain the agent uses.

    Default is the deterministic planner (provider='deterministic'): no network, no
    secrets, reproducible, easy to defend. You can switch to 'ollama' (local model) or
    'openai'/'anthropic' (needs an API key in the environment) without touching the
    attack code — the planner only asks the LLM to RANK/EXPLAIN, never to decide whether
    a vulnerability exists (SRS A-03). The LLM is never the authority on exploitation.
    """
    provider: str = os.getenv("RED_LLM_PROVIDER", "deterministic")
    model: str = os.getenv("RED_LLM_MODEL", "deterministic-planner-v1")
    max_response_chars: int = 2000    # OQ-02: how much of a long HTTP response we feed the brain
    api_key_env: str = "RED_LLM_API_KEY"  # read lazily; never hard-coded, never logged


@dataclass
class EngineConfig:
    assets_file: Path = DEFAULT_ASSETS_FILE
    out_dir: Path = OUT_DIR
    operator_role: str = "red_operator"           # matches M01 RBAC
    governor: GovernorConfig = field(default_factory=GovernorConfig)
    llm: LLMConfig = field(default_factory=LLMConfig)
    # E01-01 stretch: react to WAF 403 / rate-limit 429 by adapting.
    waf_evasion_enabled: bool = True

    def ensure_dirs(self) -> None:
        self.out_dir.mkdir(parents=True, exist_ok=True)


def default_config() -> EngineConfig:
    return EngineConfig()
