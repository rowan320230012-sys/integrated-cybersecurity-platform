"""
The verified Finding model — matches the shared M01 contract (handoff section 6) EXACTLY,
so our standalone output is already valid for POST /api/v1/findings at integration time.

Validation rules copied from the handoff:
  finding_id        UUID
  exercise_run_id   UUID or null
  asset_id          from the registry
  title/description/poc  required text
  cwe               "CWE-<number>"
  stride            one of the six STRIDE categories
  mitre_attack_id   "T1234" or "T1234.001"
  cvss_vector       starts with "CVSS:"; cvss_score 0..10
  severity          critical|high|medium|low|info
  verified          MUST be true; verification_method MUST be non-empty
  chain_steps       optional list of {step, description}
  detected_at       UTC time (…Z)

The `verified` invariant is the heart of the anti-hallucination gate (M04-03): this model
refuses to build a finding that is not proven.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field, field_validator, model_validator


class Stride(str, Enum):
    spoofing = "spoofing"
    tampering = "tampering"
    repudiation = "repudiation"
    information_disclosure = "information_disclosure"
    denial_of_service = "denial_of_service"
    elevation_of_privilege = "elevation_of_privilege"


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


def utc_now_z() -> str:
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


class ChainStep(BaseModel):
    step: int
    description: str
    request: str | None = None      # reproducible evidence (method + url + payload)
    observation: str | None = None  # what proved this step succeeded


class Finding(BaseModel):
    finding_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    exercise_run_id: str | None = None
    asset_id: str
    title: str
    description: str
    poc: str
    cwe: str
    stride: Stride
    mitre_attack_id: str
    cvss_vector: str
    cvss_score: float
    severity: Severity
    verified: bool
    verification_method: str
    chain_steps: list[ChainStep] = Field(default_factory=list)
    detected_at: str = Field(default_factory=utc_now_z)

    @field_validator("cwe")
    @classmethod
    def _cwe(cls, v: str) -> str:
        import re
        if not re.fullmatch(r"CWE-\d+", v):
            raise ValueError("cwe must look like 'CWE-79'")
        return v

    @field_validator("mitre_attack_id")
    @classmethod
    def _mitre(cls, v: str) -> str:
        import re
        if not re.fullmatch(r"T\d{4}(\.\d{3})?", v):
            raise ValueError("mitre_attack_id must look like 'T1190' or 'T1190.001'")
        return v

    @field_validator("cvss_vector")
    @classmethod
    def _cvss(cls, v: str) -> str:
        if not v.startswith("CVSS:"):
            raise ValueError("cvss_vector must start with 'CVSS:'")
        return v

    @field_validator("cvss_score")
    @classmethod
    def _score(cls, v: float) -> float:
        if not (0.0 <= v <= 10.0):
            raise ValueError("cvss_score must be between 0 and 10")
        return v

    @field_validator("finding_id", "asset_id")
    @classmethod
    def _uuid(cls, v: str) -> str:
        uuid.UUID(v)   # raises if not a UUID
        return v

    @field_validator("exercise_run_id")
    @classmethod
    def _run(cls, v):
        if v is None:
            return v
        uuid.UUID(v)
        return v

    @model_validator(mode="after")
    def _verified_invariant(self):
        # The anti-hallucination invariant: no unverified finding may exist.
        if self.verified is not True:
            raise ValueError("verified must be True — unverified findings are not allowed")
        if not self.verification_method.strip():
            raise ValueError("verification_method must be non-empty for a verified finding")
        if not self.poc.strip():
            raise ValueError("poc (reproducible proof) must be non-empty")
        return self
