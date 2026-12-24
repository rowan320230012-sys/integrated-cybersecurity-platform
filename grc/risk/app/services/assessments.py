"""Assess a risk with a chosen method. Every result is a new history row."""
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from grc.risk.app.db.models import AuditLog, Risk, RiskAssessment, RiskFinding
from grc.risk.app.domain.methodologies import METHODS
from grc.risk.app.schemas.assessment import AssessmentCreate
from grc.risk.app.services.risk_register import get_risk


def assess_risk(session: Session, risk_id: UUID, data: AssessmentCreate, role: str,
                request_id: str) -> RiskAssessment:
    get_risk(session, risk_id)
    lock(session, risk_id)
    row = add_row(session, risk_id, data.method, data.inputs.model_dump(mode="json"),
                  data.rationale, role, request_id)
    session.commit()
    return row


def add_row(session: Session, risk_id: UUID, method_id: str, inputs: dict, rationale: str,
            role: str, request_id: str) -> RiskAssessment:
    """`inputs` are what a person chose. Evidence is applied fresh each time (ADR 0001)."""
    method = METHODS[method_id]
    evidence = session.scalars(select(RiskFinding.finding_id)
                               .where(RiskFinding.risk_id == risk_id)
                               .order_by(RiskFinding.finding_id)).all()
    result = method.assess(method.Inputs.model_validate(inputs), evidence)
    row = RiskAssessment(
        risk_id=risk_id, method=method_id, method_version=method.CONFIG["version"],
        inputs=inputs, result=result.model_dump(mode="json"),
        inherent_level=result.risk_level.value, rationale=rationale, role=role)
    session.add_all([row, AuditLog(role=role, action="risk.assess", entity_id=risk_id,
                                   request_id=request_id)])
    session.flush()
    return row


def lock(session: Session, risk_id: UUID) -> None:
    """One change at a time per risk (PostgreSQL; SQLite has a single writer anyway)."""
    session.execute(select(Risk.risk_id).where(Risk.risk_id == risk_id).with_for_update())


def latest(session: Session, risk_id: UUID) -> RiskAssessment | None:
    return session.scalars(select(RiskAssessment).where(RiskAssessment.risk_id == risk_id)
                           .order_by(RiskAssessment.id.desc()).limit(1)).first()


def history(session: Session, risk_id: UUID, limit: int, offset: int):
    """Newest first."""
    get_risk(session, risk_id)
    return session.scalars(
        select(RiskAssessment).where(RiskAssessment.risk_id == risk_id)
        .order_by(RiskAssessment.id.desc()).limit(limit).offset(offset)).all()
