"""Treatments (M11-01) and approvals (M11-03). The SRS names the four strategies; the fields
that each one requires are our own choice."""
from datetime import date, datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from grc.risk.app.schemas.text import LongText, Name

Cost = Annotated[int, Field(strict=True, ge=0, le=2_000_000_000)]  # synthetic, no currency (Q4)
PENDING = "PENDING_CISO_APPROVAL"


class _Plan(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Mitigate(_Plan):
    strategy: Literal["mitigate"]
    safeguard: Name
    responsible: Name
    due_date: date
    cost: Cost


class Transfer(_Plan):
    strategy: Literal["transfer"]
    transfer_type: Literal["cyber_insurance", "outsourcing"]
    third_party: Name
    coverage: LongText  # what the third party takes over, and what stays with us
    valid_until: date
    cost: Cost


class Avoid(_Plan):
    strategy: Literal["avoid"]
    activity_to_stop: LongText
    business_effect: LongText
    responsible: Name
    due_date: date


class Accept(_Plan):
    strategy: Literal["accept"]
    reason: LongText
    valid_until: date  # an acceptance is never forever


TreatmentCreate = Annotated[Mitigate | Transfer | Avoid | Accept, Field(discriminator="strategy")]


class PlanStart(_Plan):
    """What a plan of the optimizer does not know: who does the work, and by when."""
    responsible: Name
    due_date: date


class TreatmentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    treatment_id: UUID
    risk_id: UUID
    strategy: str
    plan: dict[str, Any]
    state: str
    approval_id: UUID | None  # only for accept
    role: str
    created_at: datetime


class StatusChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["IN_PROGRESS", "COMPLETED", "CANCELLED"]


class ExceptionCreate(_Plan):
    asset_id: UUID
    policy: Name  # the rule that will not be followed
    reason: LongText
    compensating_controls: LongText
    valid_until: date


class DecisionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["APPROVED", "REJECTED"]
    approver_name: Name
    rationale: LongText


class ApprovalRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    approval_id: UUID
    kind: Literal["risk_acceptance", "policy_exception"]
    asset_id: UUID
    treatment_id: UUID | None
    request: dict[str, Any]
    status: str
    requested_role: str
    requested_at: datetime
    approver_name: str | None
    rationale: str | None
    decided_role: str | None
    decided_at: datetime | None
    levels: dict[str, Any] | None  # risk levels when the decision was signed
    seal: str | None
    seal_status: Literal["not_signed", "valid", "broken", "cannot_check"]
    in_force: bool  # approved, seal valid and not expired
    level_changed: bool  # the risk level is no longer the one that was signed
