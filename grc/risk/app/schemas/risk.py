"""What the risk register accepts and returns."""
from datetime import datetime
from typing import Annotated
from uuid import UUID

from pydantic import AfterValidator, BaseModel, ConfigDict, StringConstraints

from shared.models.finding import Stride


def _no_nul(value: str) -> str:
    if "\x00" in value:  # PostgreSQL cannot store it
        raise ValueError("NUL characters are not allowed")
    return value


Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200),
                 AfterValidator(_no_nul)]
LongText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=5000),
                     AfterValidator(_no_nul)]


class RiskCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    asset_id: UUID
    title: Name
    description: LongText
    risk_owner: Name | None = None  # empty: the asset's business owner
    stride: Stride | None = None  # empty: no finding is matched automatically


class RiskRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    risk_id: UUID
    asset_id: UUID
    title: str
    description: str
    risk_owner: str
    stride: str | None
    inherent_level: str | None  # newest assessment; None if not assessed yet
    residual_level: str | None  # after executed containments
    created_at: datetime


class AuditRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    at: datetime
    role: str
    action: str
    entity_id: UUID
    request_id: str
