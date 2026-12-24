"""What the BIA endpoints accept and return."""
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from grc.risk.app.domain.bia import RecoveryTimes, Timeline
from grc.risk.app.schemas.text import LongText


class BiaCreate(RecoveryTimes):
    asset_id: UUID
    rationale: LongText  # why these times were chosen


class BiaRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    asset_id: UUID
    mtd_minutes: int
    rto_minutes: int
    wrt_minutes: int
    rpo_minutes: int
    timeline: Timeline
    rationale: str
    role: str
    created_at: datetime


class BiaCurrent(BaseModel):
    """The times in use for an asset, and where they come from."""
    asset_id: UUID
    hostname: str
    source: Literal["registry", "assessment"]
    times: RecoveryTimes
    timeline: Timeline
