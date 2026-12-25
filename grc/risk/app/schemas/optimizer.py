"""Safeguards and optimizer runs (M11-02)."""
from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StrictInt

from grc.risk.app.schemas.text import LongText, Name

Method = Literal["nist_sp_800_30", "iso_27005", "octave_allegro", "cramm", "mehari", "ebios_rm"]


class Effect(BaseModel):
    """The values that a person expects after the safeguard, for one risk."""
    model_config = ConfigDict(extra="forbid")
    risk_id: UUID
    changes: Annotated[dict[str, str | StrictInt], Field(min_length=1, max_length=10)]


class SafeguardCreate(BaseModel):
    """Accept is not here: it costs nothing, lowers nothing, and only the CISO can decide it."""
    model_config = ConfigDict(extra="forbid")
    method: Method
    strategy: Literal["mitigate", "transfer", "avoid"]
    name: Name
    cost: Annotated[int, Field(strict=True, ge=0, le=10_000_000)]  # synthetic, no currency (Q4)
    effects: Annotated[list[Effect], Field(min_length=1, max_length=50)]
    basis: LongText  # why these values are expected
    requires: Annotated[list[UUID], Field(max_length=20)] = []
    excludes: Annotated[list[UUID], Field(max_length=20)] = []


class EffectRead(BaseModel):
    risk_id: UUID
    risk_title: str
    changes: dict[str, str | int]
    before: str | None  # residual level now; None if the estimate no longer fits
    after: str | None  # expected level with only this safeguard


class SafeguardRead(BaseModel):
    safeguard_id: UUID
    method: str
    strategy: str
    name: str
    cost: int
    basis: str
    effects: list[EffectRead]
    reduction: int  # levels, if this is the only safeguard
    requires: list[UUID]
    excludes: list[UUID]
    retired: bool
    role: str
    created_at: datetime


class OptimizeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    method: Method
    budget: Annotated[int, Field(strict=True, ge=0, le=1_000_000_000)]


class OptimizationRead(BaseModel):
    """`result` is a snapshot: later changes to risks or safeguards do not change it."""
    model_config = ConfigDict(from_attributes=True)
    optimization_id: UUID
    method: str
    budget: int
    total_cost: int
    total_reduction: int
    result: dict[str, Any]
    role: str
    created_at: datetime
