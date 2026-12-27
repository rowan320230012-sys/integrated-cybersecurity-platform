"""
M03-03 — Stateful attack-chain orchestration (the engine that ties it all together).

Flow for one target:
  1. the brain (deterministic by default) RANKS which attack vectors to try for this asset
     type (M02-01 already chose WHICH asset; this chooses WHICH attacks) — SRS A-03 keeps
     the brain to planning only.
  2. each attack module runs through the allowlist-enforced Transport, sharing one
     SessionMemory (M03-01) and one RateGovernor (M03-04). A module may itself build a
     multi-step chain (e.g. MobileApiModule: debug -> forge alg=none -> BOLA).
  3. every Candidate passes through the anti-hallucination gate (M04-03); only proven ones
     become Findings.
  4. results + the rejection log + the session memory are returned/saved for the report.

If the step budget is hit mid-run, StepBudgetExceeded stops the run CLEANLY (partial,
honest results) instead of looping — exactly what M03-04 is for.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field

from ..attacks.base import AttackContext
from ..attacks.business_logic import BusinessLogicModule
from ..attacks.llm_attacks import LlmModule
from ..attacks.mobile_api import MobileApiModule
from ..attacks.web_session import SessionMisconfigModule
from ..attacks.web_session_auth import SessionSecurityModule
from ..attacks.web_sqli import SqliModule
from ..attacks.web_ssrf import SsrfModule
from ..attacks.web_xss import XssModule
from ..config import EngineConfig, default_config
from ..inputs.asset_loader import Asset, load_assets
from ..recon.prioritize import prioritize, RankedTarget
from ..report.models import Finding
from ..transport.http_client import Transport
from ..verify.gate import AntiHallucinationGate, GateResult
from ..verify.oob_listener import OOBListener
from ..verify.results import Candidate
from .governor import RateGovernor, StepBudgetExceeded
from .llm import Brain, get_brain
from .session import SessionMemory

# vector name -> attack module class
_VECTOR_MODULE = {
    "xss": XssModule,
    "sqli": SqliModule,
    "ssrf": SsrfModule,
    "session": SessionMisconfigModule, "cors": SessionMisconfigModule,
    "clickjacking": SessionMisconfigModule,
    "session_fixation": SessionSecurityModule, "insecure_cookie": SessionSecurityModule,
    "idor": BusinessLogicModule, "business_logic": BusinessLogicModule,
    "privesc": BusinessLogicModule, "workflow_skip": BusinessLogicModule,
    "prompt_injection": LlmModule, "system_prompt_leak": LlmModule,
    "insecure_output": LlmModule,
    "bola": MobileApiModule, "jwt": MobileApiModule, "debug_endpoint": MobileApiModule,
}


@dataclass
class RunResult:
    run_id: str
    target: Asset
    findings: list[Finding] = field(default_factory=list)
    rejected: list[dict] = field(default_factory=list)
    plan: list[str] = field(default_factory=list)
    memory: SessionMemory | None = None
    stopped_early: bool = False
    governor_stats: dict = field(default_factory=dict)

    @property
    def chains(self) -> list[Finding]:
        return [f for f in self.findings if len(f.chain_steps) >= 2]


class RedEngine:
    def __init__(self, config: EngineConfig | None = None, brain: Brain | None = None):
        self.config = config or default_config()
        self.brain = brain or get_brain(self.config.llm)

    # -- target selection (M02-01) -----------------------------------------
    def choose_targets(self, reachable_only: bool = True) -> list[RankedTarget]:
        assets = load_assets(self.config.assets_file)
        return prioritize(assets, reachable_only=reachable_only)

    def _modules_for(self, asset_type: str):
        """Deterministically ordered, de-duplicated module list for an asset type."""
        planned = self.brain.plan(asset_type)
        self._last_plan = [v.name for v in planned]
        seen = set()
        modules = []
        for vector in self._last_plan:
            cls = _VECTOR_MODULE.get(vector)
            if cls and cls not in seen:
                seen.add(cls)
                modules.append(cls())
        # always include the API/web safety-net modules even if not explicitly planned
        for cls in (XssModule, SqliModule, SsrfModule, SessionMisconfigModule,
                    SessionSecurityModule, BusinessLogicModule, LlmModule, MobileApiModule):
            if cls not in seen:
                seen.add(cls)
                modules.append(cls())
        return modules

    # -- run one exercise against one asset --------------------------------
    def run_against(self, asset: Asset, run_id: str | None = None,
                    override_base_url: str | None = None,
                    modules: list | None = None) -> RunResult:
        """Run an exercise against `asset`. `override_base_url` points the engine at a LAB
        COPY of the asset (e.g. http://127.0.0.1:<port>) while keeping the asset's real id,
        criticality and standards for prioritisation and reporting. The override is still
        subject to the allowlist (loopback / lab subnet only)."""
        target_url = override_base_url or asset.base_url
        if target_url is None:
            raise ValueError(f"{asset.hostname} is not an HTTP target Red can reach")
        run_id = run_id or str(uuid.uuid4())
        memory = SessionMemory(run_id=run_id, target_asset_id=asset.asset_id)
        governor = RateGovernor(self.config.governor)
        oob = OOBListener().start()
        transport = Transport(run_id=run_id, governor=governor, memory=memory)

        ctx = AttackContext(transport=transport, asset=asset, base_url=target_url,
                            memory=memory, oob=oob)
        candidates: list[Candidate] = []
        stopped = False
        # `modules` lets a caller run a specific adapter (e.g. the Juice Shop module against
        # a real app) instead of the default PayLite-tuned set chosen by asset type.
        run_modules = modules if modules is not None else self._modules_for(asset.type)
        if modules is not None:
            self._last_plan = [m.name for m in run_modules]
        try:
            for module in run_modules:
                try:
                    candidates.extend(module.run(ctx))
                except StepBudgetExceeded:
                    memory.note(f"step budget reached during {module.name}; stopping cleanly")
                    stopped = True
                    break
                except Exception as exc:   # a failing module must not kill the whole run
                    memory.note(f"module {module.name} errored (continuing): {exc}")
        finally:
            oob.stop()

        gate: GateResult = AntiHallucinationGate(exercise_run_id=run_id).filter(candidates)
        self.config.ensure_dirs()
        memory.save(self.config.out_dir / f"session_{run_id}.json")

        return RunResult(
            run_id=run_id,
            target=asset,
            findings=gate.findings,
            rejected=gate.rejected,
            plan=getattr(self, "_last_plan", []),
            memory=memory,
            stopped_early=stopped,
            governor_stats={
                "requests_made": governor.stats.requests_made,
                "duplicates_blocked": governor.stats.duplicates_blocked,
            },
        )
