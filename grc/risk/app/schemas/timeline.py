"""The story of one risk, read from what is already stored."""
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel

Kind = Literal["risk", "assessment", "finding", "patch", "incident", "control", "treatment",
               "decision", "review"]


class LevelStep(BaseModel):
    before: str | None  # None: first assessment, or the one before used another method
    after: str | None  # None: residual risk was not calculated


class TimelineEvent(BaseModel):
    at: datetime  # when this system recorded it; the story is sorted by this
    kind: Kind
    title: str
    detail: str | None = None
    happened_at: datetime | None = None  # when it happened, as reported by the sender or a person
    role: str | None = None
    page: str | None = None
    inherent: LevelStep | None = None
    residual: LevelStep | None = None


class TimelineRead(BaseModel):
    risk_id: UUID
    events: list[TimelineEvent]  # oldest first
