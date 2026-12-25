"""The hand-over file of the compliance part (`/export.json`), and what we show of it.

Only the fields used here are read and stored. Other fields are ignored, so that part can add more.
"""
from datetime import date, datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints, model_validator

from grc.risk.app.schemas.text import LongText, Name, no_nul
from shared.models.common import UtcTime
from shared.models.finding import Finding
from shared.models.incident import Incident

FORMAT = "compliance-export/0.1"
ControlId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._-]{1,30}$")]
State = Literal["implemented", "partial", "missing", "drifted"]
Note = Annotated[str, StringConstraints(max_length=5000), AfterValidator(no_nul)]


class Control(BaseModel):
    control_id: ControlId
    title: Name
    status: Name  # what the company says; `state` also counts the evidence against it
    note: Note = ""
    state: State


class Gap(BaseModel):
    framework: Name
    citation: Name
    requirement: LongText
    state: Name


class Clause(BaseModel):
    citation: Name


class Document(BaseModel):
    policy: Name
    standard: Name
    sop: Name


class Evidence(BaseModel):
    type: Name
    id: Name
    title: Name
    source: Name


class TracedControl(BaseModel):
    control_id: ControlId


class Trace(BaseModel):
    control: TracedControl
    clauses: list[Clause] = Field(max_length=1000)
    documents: list[Document] = Field(max_length=1000)
    evidence: list[Evidence] = Field(max_length=1000)


class ComplianceExport(BaseModel):
    format: Name = Field(alias="schema")
    generated_at: UtcTime
    controls: list[Control] = Field(min_length=1, max_length=1000)
    gaps: list[Gap] = Field(max_length=5000)
    traces: list[Trace] = Field(max_length=1000)

    @model_validator(mode="after")
    def consistent(self):
        if self.format.split()[0] != FORMAT:
            raise ValueError(f"this service reads {FORMAT}, not {self.format}")
        known = {c.control_id for c in self.controls}
        traced = [t.control.control_id for t in self.traces]
        if len(known) != len(self.controls) or len(set(traced)) != len(traced):
            raise ValueError("a control_id is there twice")
        if set(traced) - known:
            raise ValueError("a trace names a control that is not in the list")
        return self


class HandedFinding(BaseModel):
    finding: Finding
    patch_status: Literal["verified", "failed"] | None  # the latest retest


class HandedTreatment(BaseModel):
    strategy: str
    state: str


class HandedRisk(BaseModel):
    risk_id: UUID
    title: str
    hostname: str
    method: str | None
    inherent_level: str | None
    residual_level: str | None
    control_ids: list[str]
    treatments: list[HandedTreatment]


class HandedException(BaseModel):
    policy: str
    hostname: str
    valid_until: date


class HandedRecommendation(BaseModel):
    """Advice of the newest after-action review of an incident. A draft is marked as a draft."""
    aar_id: UUID
    hostname: str
    policy: str  # our name for it; the compliance part decides which of its policies that is
    recommendation: str
    because: list[str]
    review_status: Literal["DRAFT", "SIGNED"]


class RiskExport(BaseModel):
    """What the compliance part gets from us: evidence for drift, and the end of its trace."""
    format: str = Field(default="risk-export/0.1 (proposed, not agreed)", alias="schema")
    generated_at: datetime
    findings: list[HandedFinding]
    incidents: list[Incident]
    risks: list[HandedRisk]
    policy_exceptions: list[HandedException]  # signed by the CISO and still in force
    policy_recommendations: list[HandedRecommendation]


class ImportRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    export_id: UUID
    source: str
    generated_at: datetime
    received_at: datetime


class ControlRead(Control):
    clauses: list[str]
    documents: list[Document]
    evidence: list[Evidence]
    risk_ids: list[UUID]


class ComplianceRead(ImportRead):
    controls: list[ControlRead]
    gaps: list[Gap]


class ControlLink(BaseModel):
    model_config = ConfigDict(extra="forbid")
    control_id: ControlId


class RiskControlRead(BaseModel):
    control_id: str
    linked_at: datetime
    control: ControlRead | None  # None: not in the newest file
