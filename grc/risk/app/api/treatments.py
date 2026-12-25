"""Treatments (M11-01), policy exceptions and CISO approvals (M11-03)."""
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Request

from grc.risk.app.api.access import people
from grc.risk.app.api.risks import Db, Limit, Offset, allowed
from grc.risk.app.schemas.treatment import (ApprovalRead, DecisionCreate, ExceptionCreate,
                                            PlanStart, StatusChange, TreatmentCreate,
                                            TreatmentRead)
from grc.risk.app.services import approvals, treatments

router = APIRouter(prefix="/api/v1", tags=["Treatments and approvals"],
                   dependencies=[Depends(allowed)])
Role = Annotated[str, Depends(allowed)]


@router.post("/risks/{risk_id}/treatments", status_code=201, response_model=TreatmentRead)
def create_treatment(risk_id: UUID, data: TreatmentCreate, request: Request, session: Db,
                     role: Role):
    """`accept` starts as PENDING_CISO_APPROVAL, the other three as PLANNED."""
    return treatments.create(session, risk_id, data, role, request.state.request_id)


@router.post("/optimizations/{optimization_id}/treatments", status_code=201,
             response_model=list[TreatmentRead])
def start_plan(optimization_id: UUID, data: PlanStart, request: Request, session: Db, role: Role):
    """Start the chosen "mitigate" safeguards of a plan. No risk level changes."""
    return treatments.start_plan(session, optimization_id, data, role, request.state.request_id)


@router.get("/risks/{risk_id}/treatments", response_model=list[TreatmentRead])
def list_treatments(risk_id: UUID, session: Db):
    return treatments.list_for_risk(session, risk_id)


@router.get("/treatments", response_model=list[TreatmentRead])
def list_all_treatments(session: Db, limit: Limit = 50, offset: Offset = 0):
    """Of every risk, newest first."""
    return treatments.list_all(session, limit, offset)


@router.post("/treatments/{treatment_id}/status", response_model=TreatmentRead)
def change_status(treatment_id: UUID, data: StatusChange, request: Request, session: Db,
                  role: Role):
    return treatments.change_status(session, treatment_id, data.status, role,
                                    request.state.request_id)


@router.post("/policy-exceptions", status_code=201, response_model=ApprovalRead)
def request_exception(data: ExceptionCreate, request: Request, session: Db, role: Role):
    row = approvals.request_exception(session, data, role, request.state.request_id)
    return approvals.view(session, row)


@router.get("/approvals", response_model=list[ApprovalRead])
def list_approvals(session: Db, limit: Limit = 50, offset: Offset = 0,
                   status: Literal["PENDING_CISO_APPROVAL", "APPROVED", "REJECTED"] | None = None):
    return [approvals.view(session, row)
            for row in approvals.list_approvals(session, status, limit, offset)]


@router.get("/approvals/{approval_id}", response_model=ApprovalRead)
def get_approval(approval_id: UUID, session: Db):
    return approvals.view(session, approvals.get_approval(session, approval_id))


@router.post("/approvals/{approval_id}/decision", response_model=ApprovalRead)
def decide(approval_id: UUID, data: DecisionCreate, request: Request, session: Db,
           role: Annotated[str, Depends(people("ciso"))]):
    """Role `ciso` only: an admin cannot approve."""
    row = approvals.decide(session, approval_id, data, role, request.state.request_id)
    return approvals.view(session, row)
