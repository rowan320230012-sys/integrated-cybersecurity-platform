"""API-04 incident (DRAFT until the Blue and GRC owners agree)."""
from enum import Enum
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from shared.models.common import UtcTime


class ContainmentStatus(str, Enum):
    PENDING_APPROVAL = "pending_approval"
    EXECUTED = "executed"
    REJECTED = "rejected"
    FAILED = "failed"


class Feature(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1)
    contribution: float


class Explanation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    top_features: list[Feature] = Field(min_length=1)
    evidence: list[str] = Field(min_length=1)
    rationale: str = Field(min_length=1)


class Containment(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: str = Field(min_length=1)
    status: ContainmentStatus
    approved_by: str | None = None
    tier: int = Field(ge=1, le=4)


class Incident(BaseModel):
    model_config = ConfigDict(extra="forbid")
    incident_id: UUID
    exercise_run_id: UUID | None = None
    asset_id: UUID
    alert_type: str = Field(min_length=1)
    mitre_attack_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    confidence: float = Field(ge=0, le=1)
    xai_explanation: Explanation
    first_event_at: UtcTime | None = None  # when the activity began; needed to check MTTD
    detected_at: UtcTime
    contained_at: UtcTime | None = None
    resolved_at: UtcTime | None = None
    mttd_sec: float | None = Field(None, ge=0)
    mttc_sec: float | None = Field(None, ge=0)
    mttr_sec: float | None = Field(None, ge=0)
    containment: Containment
    # Optional extras the GRC part asked for (Q9). Senders that do not know them leave them out.
    related_finding_ids: list[UUID] | None = None   # findings this incident is about
    patch_status: Literal["verified", "failed"] | None = None  # result of the retest after a patch
    patch_verified_at: UtcTime | None = None        # when that retest ran
    personal_data_affected: bool | None = None      # needed for the breach clock (M12-03)
    updated_at: UtcTime | None = None               # lets a reader ignore an older delivery

    @model_validator(mode="after")
    def patch_fields_agree(self):
        if self.patch_verified_at is not None:
            if self.patch_status is None:
                raise ValueError("patch_verified_at needs patch_status")
            if self.patch_verified_at < self.detected_at:
                raise ValueError("patch_verified_at cannot be before detected_at")
        return self

    @model_validator(mode="after")
    def times_in_order(self):
        times = [t for t in (self.first_event_at, self.detected_at,
                             self.contained_at, self.resolved_at) if t is not None]
        if times != sorted(times):
            raise ValueError("order must be first_event_at <= detected_at "
                             "<= contained_at <= resolved_at")
        return self


class IncidentUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    contained_at: UtcTime | None = None
    resolved_at: UtcTime | None = None
    containment: Containment | None = None
    related_finding_ids: list[UUID] | None = None
    patch_status: Literal["verified", "failed"] | None = None
    patch_verified_at: UtcTime | None = None
    personal_data_affected: bool | None = None
    updated_at: UtcTime | None = None
