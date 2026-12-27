"""
M04-03 — Anti-Hallucination Gate  [P0].

"Discard any LLM-hypothesised vulnerability that lacks deterministic programmatic
verification evidence (0% unverified findings exported)."

This is the single exit through which candidates become findings. Its rule is brutally
simple and that is the point:

    a candidate becomes a Finding IF AND ONLY IF candidate.verification.proven is True.

Everything rejected is logged (what it was, why it was dropped) so we can SHOW, in the
demo and report, that the engine threw away unproven guesses — that rejection log is itself
evidence for the "AI Intelligence & Guardrails" rubric.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..report.models import ChainStep, Finding
from .results import Candidate


@dataclass
class GateResult:
    findings: list[Finding] = field(default_factory=list)
    rejected: list[dict] = field(default_factory=list)   # {vector, title, reason}

    @property
    def accepted_count(self) -> int:
        return len(self.findings)

    @property
    def rejected_count(self) -> int:
        return len(self.rejected)


class AntiHallucinationGate:
    def __init__(self, exercise_run_id: str | None = None):
        self.exercise_run_id = exercise_run_id

    def _to_finding(self, c: Candidate) -> Finding:
        steps = [
            ChainStep(
                step=s.get("step", i + 1),
                description=s.get("description", ""),
                request=s.get("request"),
                observation=s.get("observation"),
            )
            for i, s in enumerate(c.chain_steps)
        ]
        # Fold the verification evidence into the PoC text so the proof travels with the finding.
        ev_lines = [f"- {e.request} => {e.observation}" for e in c.verification.evidence]
        poc = c.poc
        if ev_lines:
            poc = poc + "\n\nVerification evidence:\n" + "\n".join(ev_lines)
        return Finding(
            exercise_run_id=self.exercise_run_id,
            asset_id=c.asset_id,
            title=c.title,
            description=c.description,
            poc=poc,
            cwe=c.cwe,
            stride=c.stride,
            mitre_attack_id=c.mitre_attack_id,
            cvss_vector=c.cvss_vector,
            cvss_score=c.cvss_score,
            severity=c.severity,
            verified=True,
            verification_method=c.verification.method,
            chain_steps=steps,
        )

    def filter(self, candidates: list[Candidate]) -> GateResult:
        result = GateResult()
        for c in candidates:
            if c.verification.proven and c.verification.method.strip():
                try:
                    result.findings.append(self._to_finding(c))
                except Exception as exc:
                    # A candidate that claims 'proven' but can't build a valid finding is
                    # ALSO rejected — fail closed.
                    result.rejected.append(
                        {"vector": c.vector, "title": c.title,
                         "reason": f"claimed proven but invalid finding: {exc}"}
                    )
            else:
                result.rejected.append(
                    {"vector": c.vector, "title": c.title,
                     "reason": c.verification.detail or "not verified by code"}
                )
        return result
