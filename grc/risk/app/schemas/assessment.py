"""What a risk assessment accepts and returns."""
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from grc.risk.app.domain.methodologies.nist import NistInputs
from grc.risk.app.schemas.risk import LongText


class AssessmentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    method: Literal["nist_sp_800_30"]
    inputs: NistInputs
    rationale: LongText  # why these levels were chosen


class AssessmentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    risk_id: UUID
    method: str
    method_version: str
    inputs: dict[str, Any]
    result: dict[str, Any]
    inherent_level: str
    residual_level: str | None  # None: assessed before M10-04 existed
    rationale: str
    role: str
    created_at: datetime
