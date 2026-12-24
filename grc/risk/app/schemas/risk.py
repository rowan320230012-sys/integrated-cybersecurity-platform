"""What the risk register accepts and returns."""
from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from grc.risk.app.schemas.text import LongText, Name
from shared.models.finding import Stride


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
    method: str | None  # levels of different methods cannot be compared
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
