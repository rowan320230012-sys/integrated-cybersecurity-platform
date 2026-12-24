"""What the finding endpoints return. The input format is M01's Finding model."""
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from grc.risk.app.schemas.incident import ResidualChange
from grc.risk.app.schemas.text import LongText
from shared.models.common import UtcTime


class RiskChange(BaseModel):
    """Inherent level before and after. Both are None if the risk has no assessment yet."""
    risk_id: UUID
    before: str | None
    after: str | None


class FindingOutcome(BaseModel):
    finding_id: UUID
    duplicate: bool
    changes: list[RiskChange]


class FindingRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    finding_id: UUID
    asset_id: UUID
    stride: str
    detected_at: datetime
    received_at: datetime
    data: dict[str, Any]
    patch_status: Literal["verified", "failed"] | None  # latest retest after a patch
    risk_ids: list[UUID]  # empty: needs a person to look at it


class LinkCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    finding_id: UUID


class PatchCreate(BaseModel):
    """`verified`: the retest no longer works. `failed`: it still works."""
    model_config = ConfigDict(extra="forbid")
    result: Literal["verified", "failed"]
    checked_at: UtcTime
    evidence: LongText


class PatchOutcome(BaseModel):
    finding_id: UUID
    patch_status: Literal["verified", "failed"]
    changes: list[ResidualChange]
