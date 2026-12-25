"""Risk register, assessment and audit log endpoints, for the CISO and admin roles."""
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from grc.risk.app.api.access import allowed
from grc.risk.app.db.session import get_session
from grc.risk.app.domain import treatment_effect
from grc.risk.app.domain.methodologies import METHODS
from grc.risk.app.domain.methodologies.common import ALL_RULES
from grc.risk.app.ingestion.fixtures import load_assets
from grc.risk.app.schemas.assessment import AssessmentCreate, AssessmentRead
from grc.risk.app.schemas.risk import AuditRead, RiskCreate, RiskRead
from grc.risk.app.schemas.timeline import TimelineRead
from grc.risk.app.services import assessments, risk_register, timeline
from shared.models.asset import Asset

router = APIRouter(prefix="/api/v1", tags=["Risk register"], dependencies=[Depends(allowed)])

Db = Annotated[Session, Depends(get_session)]
Limit = Annotated[int, Query(ge=1, le=200)]
Offset = Annotated[int, Query(ge=0, le=1_000_000)]


@router.post("/risks", status_code=201, response_model=RiskRead)
def create_risk(data: RiskCreate, request: Request, session: Db,
                role: Annotated[str, Depends(allowed)]):
    return risk_register.create_risk(session, data, role, request.state.request_id)


@router.get("/risks", response_model=list[RiskRead])
def list_risks(session: Db, asset_id: UUID | None = None, limit: Limit = 50, offset: Offset = 0):
    return risk_register.list_risks(session, asset_id, limit, offset)


@router.get("/risks/{risk_id}", response_model=RiskRead)
def get_risk(risk_id: UUID, session: Db):
    return risk_register.get_risk(session, risk_id)


@router.get("/assets", response_model=list[Asset])
def list_assets():
    """The shared asset registry, read from fixtures/assets.json."""
    return list(load_assets().values())


@router.get("/methodologies")
def list_methodologies():
    """Every method with its full tables and source, so that nothing is hidden."""
    return [{**method.CONFIG, "evidence_rules": {"status": "team assumption", **method.RULES,
                                                  "verified_patch": ALL_RULES["verified_patch"]},
             "safeguard_fields": list(treatment_effect.fields(method.CONFIG["id"]))}
            for method in METHODS.values()]


@router.post("/risks/{risk_id}/recalculate", status_code=201, response_model=AssessmentRead)
def assess_risk(risk_id: UUID, data: AssessmentCreate, request: Request, session: Db,
                role: Annotated[str, Depends(allowed)]):
    return assessments.assess_risk(session, risk_id, data, role, request.state.request_id)


@router.get("/risks/{risk_id}/history", response_model=list[AssessmentRead])
def assessment_history(risk_id: UUID, session: Db, limit: Limit = 50, offset: Offset = 0):
    return assessments.history(session, risk_id, limit, offset)


@router.get("/risks/{risk_id}/timeline", response_model=TimelineRead)
def risk_timeline(risk_id: UUID, session: Db):
    """Everything recorded about one risk, oldest first. It makes no new score."""
    return timeline.read(session, risk_id)


@router.get("/audit-log", response_model=list[AuditRead])
def list_audit(session: Db, limit: Limit = 50, offset: Offset = 0):
    return risk_register.list_audit(session, limit, offset)
