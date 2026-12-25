"""The four treatment strategies (M11-01). Treatments do not change risk levels:
the SRS gives no rule for that (Q13)."""
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from grc.risk.app.db.models import Approval, AuditLog, Treatment
from grc.risk.app.schemas.treatment import PENDING, TreatmentCreate
from grc.risk.app.services import assessments
from grc.risk.app.services.approvals import not_in_the_past
from grc.risk.app.services.risk_register import get_risk
from shared.services.errors import ApiError

NEXT = {"PLANNED": ("IN_PROGRESS", "CANCELLED"), "IN_PROGRESS": ("COMPLETED", "CANCELLED")}


def create(session: Session, risk_id: UUID, data: TreatmentCreate, role: str,
           request_id: str) -> Treatment:
    risk = get_risk(session, risk_id)
    not_in_the_past(getattr(data, "due_date", None) or data.valid_until)
    plan = data.model_dump(mode="json", exclude={"strategy"})
    accept = data.strategy == "accept"
    if accept:
        assessments.lock_asset(session, risk.asset_id)
        if risk.inherent_level is None:
            raise ApiError(409, "NOT_ASSESSED", "Assess the risk before asking to accept it")
        if session.scalar(select(Approval.approval_id).join(Treatment).where(
                Treatment.risk_id == risk_id, Approval.status == PENDING)):
            raise ApiError(409, "ALREADY_PENDING", "An acceptance of this risk is already waiting")
    row = Treatment(risk_id=risk_id, strategy=data.strategy, role=role,
                    status=None if accept else "PLANNED", stored_plan={} if accept else plan)
    session.add(row)
    session.flush()
    session.add(AuditLog(role=role, action="treatment.create", entity_id=row.treatment_id,
                         request_id=request_id))
    if accept:  # the terms are kept once, in the request that gets sealed
        row.approval = Approval(kind="risk_acceptance", asset_id=risk.asset_id, status=PENDING,
                                requested_role=role, request={**plan, "risk_id": str(risk_id),
                                                              "risk_title": risk.title})
        session.flush()
        session.add(AuditLog(role=role, action="approval.request", request_id=request_id,
                             entity_id=row.approval.approval_id))
    session.commit()
    return row


def change_status(session: Session, treatment_id: UUID, status: str, role: str,
                  request_id: str) -> Treatment:
    row = session.get(Treatment, treatment_id)
    if row is None:
        raise ApiError(404, "NOT_FOUND", "Unknown treatment_id")
    if row.strategy == "accept":
        raise ApiError(409, "CISO_APPROVAL_REQUIRED",
                       "An acceptance changes only when the CISO signs the approval")
    before = row.status
    done = None
    if status in NEXT.get(before, ()):
        done = session.execute(update(Treatment).values(status=status).where(
            Treatment.treatment_id == treatment_id, Treatment.status == before)
            .execution_options(synchronize_session=False))
    if done is None or done.rowcount != 1:
        session.rollback()
        raise ApiError(409, "INVALID_TRANSITION", f"Cannot go from {before} to {status}")
    session.add(AuditLog(role=role, action=f"treatment.{status.lower()}", entity_id=treatment_id,
                         request_id=request_id))
    session.commit()
    session.refresh(row)
    return row


def list_for_risk(session: Session, risk_id: UUID):
    """Newest first."""
    get_risk(session, risk_id)
    return session.scalars(select(Treatment).where(Treatment.risk_id == risk_id)
                           .order_by(Treatment.created_at.desc(), Treatment.treatment_id)).all()
