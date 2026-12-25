"""What the M12 endpoints accept and return (recovery, vendors, breaches, CSIRT, reviews)."""
from datetime import date, datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from grc.risk.app.domain.bia import MoreThanZero, RecoveryTimes, ZeroOrMore
from grc.risk.app.domain.breach import Clock, Risk
from grc.risk.app.domain.recovery import Plan, PlanResult, SiteAdvice, SiteOption
from grc.risk.app.domain.sla import Gap, Measured, Scan, Terms
from grc.risk.app.schemas.text import LongText, Name
from shared.models.common import UtcTime

AssetIds = Annotated[list[UUID], Field(min_length=1, max_length=50)]
StrictBool = Annotated[bool, Field(strict=True)]
CsirtRole = Literal["incident_manager", "technical_lead", "legal_privacy", "communications", "ciso"]


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _Row(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    role: str
    created_at: datetime


class ServiceCreate(_In):
    name: Name
    owner: Name
    criticality_tier: Annotated[int, Field(strict=True, ge=1, le=4)]  # 1 = most critical
    mtd_minutes: MoreThanZero
    asset_ids: AssetIds
    rationale: LongText


class ServiceAsset(BaseModel):
    asset_id: UUID
    hostname: str
    direct: bool  # False: needed only through another system
    asset_tier: int
    recovery_minutes: int  # RTO + WRT
    problems: list[str]


class ServiceRead(_Row):
    service_id: UUID
    name: str
    owner: str
    criticality_tier: int
    mtd_minutes: int
    rationale: str
    assets: list[ServiceAsset]
    status: Literal["OK", "GAPS"]
    retired: bool


class AssetCriticality(BaseModel):
    asset_id: UUID
    hostname: str
    registry_tier: int
    effective_tier: int  # the most critical of itself and everything that needs it
    raised_by: list[str]


class PlanCreate(Plan):
    asset_id: UUID


class PlanRead(_Row):
    id: int
    asset_id: UUID
    plan: Plan
    status_then: str
    result: PlanResult  # calculated now, with the recovery times of now


class SiteRequest(_In):
    asset_id: UUID
    budget: Annotated[int, Field(strict=True, ge=0, le=1_000_000_000)]  # synthetic
    options: Annotated[list[SiteOption], Field(min_length=1, max_length=20)]


class SiteRead(_Row):
    id: int
    asset_id: UUID
    budget: int
    times: RecoveryTimes
    result: SiteAdvice


class VendorCreate(_In):
    name: Name
    service: Name
    contact: Name
    asset_ids: AssetIds


SlaText = Annotated[str, Field(min_length=20, max_length=200_000)]


class SlaCreate(_In):
    source_name: Name
    text: SlaText
    terms: Terms


class SlaRead(_Row):
    id: int
    source_name: str
    terms: Terms
    gaps: list[Gap]  # calculated now
    scan: Scan


class MeasurementCreate(_In):
    period_start: date
    period_end: date
    downtime_minutes: ZeroOrMore


class MeasurementRead(_Row):
    id: int
    period_start: date
    period_end: date
    downtime_minutes: int
    result: Measured


class VendorRead(_Row):
    vendor_id: UUID
    name: str
    service: str
    contact: str
    asset_ids: list[UUID]
    retired: bool
    status: Literal["NO_SLA", "GAPS", "OK"]
    sla: SlaRead | None
    measurements: list[MeasurementRead]


class BreachAssessment(_In):
    """Which laws apply is a person's decision. The asset's standards are only a hint."""
    regimes: Annotated[list[Literal["gdpr", "egypt_pdpl"]], Field(max_length=10)]
    risk_to_people: Risk
    national_security: StrictBool
    reason: LongText


class IncidentBreachCreate(_In):
    title: Name
    aware_at: UtcTime  # when we knew that personal data is affected; a person decides
    assessment: BreachAssessment


class BreachCreate(IncidentBreachCreate):
    asset_id: UUID
    incident_id: UUID | None = None


class NoticeCreate(_In):
    regime: Literal["gdpr", "egypt_pdpl"]
    duty: Name
    sent_at: UtcTime
    reference: LongText
    late_reason: LongText | None = None


class CaseClose(_In):
    reason: LongText


class BreachEventRead(_Row):
    kind: str
    duty: str | None
    data: dict[str, Any]


class BreachRead(_Row):
    case_id: UUID
    asset_id: UUID
    incident_id: UUID | None
    title: str
    aware_at: datetime
    status: Literal["OPEN", "CLOSED"]
    assessment: BreachAssessment
    suggested_regimes: list[str]
    clocks: list[Clock]
    call_now: dict[str, str]  # CSIRT role and person, from the escalation table
    events: list[BreachEventRead]


class CsirtAssign(_In):
    person: Name
    contact: Name
    backup: Name


class CsirtRead(BaseModel):
    status: str
    legend: dict[str, str]
    roles: dict[str, str]
    activities: list[dict[str, str]]
    escalation: dict[str, list[str]]
    people: dict[str, CsirtAssign | None]
    gaps: list[str]


class ReviewCreate(_In):
    notes: LongText | None = None  # lessons learned, in a person's words


class ReviewSign(_In):
    signer_name: Name
    rationale: LongText


class ReviewRead(_Row):
    aar_id: UUID
    incident_id: UUID
    version: int
    status: Literal["DRAFT", "SIGNED"]
    content: dict[str, Any]
    signer_name: str | None
    sign_rationale: str | None
    signed_at: datetime | None
    seal: str | None
    seal_status: Literal["not_signed", "valid", "broken", "cannot_check"]
    incident_changed: bool  # the incident was updated after this review was written


class MeanTimes(BaseModel):
    incidents: int
    mean_seconds: dict[str, float | None]
    counted: dict[str, int]  # incidents that have both times
    missed_target: dict[str, int]
