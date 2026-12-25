"""The numbers of the first screen."""
from pydantic import BaseModel

from grc.risk.app.schemas.resilience import MeanTimes


class LevelCount(BaseModel):
    level: str
    inherent: int
    residual: int


class MethodCount(BaseModel):
    method: str
    name: str
    risks: int
    residual_not_calculated: int
    levels: list[LevelCount]  # highest first


class ToDo(BaseModel):
    id: str
    text: str
    count: int
    page: str
    urgent: bool


class DashboardRead(BaseModel):
    risks: int
    not_assessed: int
    methods: list[MethodCount]
    to_do: list[ToDo]
    response: MeanTimes
