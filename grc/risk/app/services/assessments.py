"""Assess a risk with a chosen method. Every result is a new history row."""
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from grc.risk.app.db.models import AuditLog, RiskAssessment
from grc.risk.app.domain.methodologies import METHODS
from grc.risk.app.schemas.assessment import AssessmentCreate
from grc.risk.app.services.risk_register import get_risk


def assess_risk(session: Session, risk_id: UUID, data: AssessmentCreate, role: str,
                request_id: str) -> RiskAssessment:
    get_risk(session, risk_id)
    method = METHODS[data.method]
    result = method.assess(data.inputs)
    row = RiskAssessment(
        risk_id=risk_id, method=data.method, method_version=method.CONFIG["version"],
        inputs=data.inputs.model_dump(mode="json"), result=result.model_dump(mode="json"),
        inherent_level=result.risk_level.value, rationale=data.rationale, role=role)
    session.add_all([row, AuditLog(role=role, action="risk.assess", entity_id=risk_id,
                                   request_id=request_id)])
    session.commit()
    return row


def history(session: Session, risk_id: UUID, limit: int, offset: int):
    """Newest first."""
    get_risk(session, risk_id)
    return session.scalars(
        select(RiskAssessment).where(RiskAssessment.risk_id == risk_id)
        .order_by(RiskAssessment.id.desc()).limit(limit).offset(offset)).all()
