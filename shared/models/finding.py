"""API-03 finding (DRAFT until the Red and GRC owners agree)."""
from enum import Enum
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from shared.models.common import Severity, UtcTime


class Stride(str, Enum):
    SPOOFING = "spoofing"
    TAMPERING = "tampering"
    REPUDIATION = "repudiation"
    INFORMATION_DISCLOSURE = "information_disclosure"
    DENIAL_OF_SERVICE = "denial_of_service"
    ELEVATION_OF_PRIVILEGE = "elevation_of_privilege"


class ChainStep(BaseModel):
    model_config = ConfigDict(extra="forbid")
    step: int = Field(ge=1)
    description: str = Field(min_length=1)
    # Optional extras proposed by the Red part (DEP-01): what was sent and what came back,
    # so a chained finding can be reproduced. Senders that do not know them leave them out.
    request: str | None = None
    observation: str | None = None


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    finding_id: UUID
    exercise_run_id: UUID | None = None
    asset_id: UUID
    title: str = Field(min_length=1)
    description: str = Field(min_length=1)
    cwe: str = Field(pattern=r"^CWE-\d+$")
    stride: Stride
    mitre_attack_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    cvss_vector: str = Field(pattern=r"^CVSS:")
    cvss_score: float = Field(ge=0, le=10)
    severity: Severity
    verified: bool
    verification_method: str = ""
    poc: str = Field(min_length=1)
    chain_steps: list[ChainStep] = Field(default_factory=list)
    detected_at: UtcTime
