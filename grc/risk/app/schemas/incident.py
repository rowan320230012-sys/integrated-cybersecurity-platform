"""What the incident endpoints return. The input format is M01's Incident model."""
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class ResidualChange(BaseModel):
    """Residual level before and after. All None if the risk has no assessment yet."""
    risk_id: UUID
    inherent: str | None
    residual_before: str | None
    residual_after: str | None


class IncidentOutcome(BaseModel):
    incident_id: UUID
    result: Literal["created", "updated", "duplicate", "older_ignored"]
    changes: list[ResidualChange]


class IncidentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    incident_id: UUID
    asset_id: UUID
    mitre_attack_id: str
    containment_status: str
    detected_at: datetime
    received_at: datetime
    updated_at: datetime
    data: dict[str, Any]
    risk_ids: list[UUID]  # empty: needs a person to look at it


class IncidentLinkCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    incident_id: UUID
