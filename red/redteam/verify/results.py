"""
Shared result/candidate types used by attacks (producers) and the gate (consumer).

A Candidate is a HYPOTHESIS an attack module raises. It only becomes a Finding if its
VerificationResult.proven is True (enforced by the anti-hallucination gate, M04-03).
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Evidence:
    """One reproducible piece of proof: what we sent and what came back."""
    request: str                 # e.g. "GET http://127.0.0.1:5000/item?id=2"
    observation: str             # what proved success (status diff, OOB hit, DOM beacon…)
    response_excerpt: str = ""   # trimmed response text


@dataclass
class VerificationResult:
    proven: bool
    method: str                  # becomes Finding.verification_method
    evidence: list[Evidence] = field(default_factory=list)
    detail: str = ""

    @classmethod
    def unproven(cls, detail: str) -> "VerificationResult":
        return cls(proven=False, method="", detail=detail)


@dataclass
class Candidate:
    """A potential finding emitted by an attack module."""
    vector: str
    asset_id: str
    title: str
    description: str
    cwe: str
    stride: str
    mitre_attack_id: str
    cvss_vector: str
    cvss_score: float
    severity: str
    poc: str
    verification: VerificationResult
    # chain context, filled by the planner when this candidate is a link in a chain
    chain_steps: list[dict] = field(default_factory=list)

    @property
    def proven(self) -> bool:
        return self.verification.proven
