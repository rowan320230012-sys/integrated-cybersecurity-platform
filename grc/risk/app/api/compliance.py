"""Controls and gaps from the compliance part (M08, M09), linked to risks by a person."""
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, File, Request, UploadFile

from grc.risk.app.api.risks import Db, allowed
from grc.risk.app.ingestion import compliance as source
from grc.risk.app.schemas.compliance import ComplianceRead, ControlLink, ImportRead, RiskControlRead
from grc.risk.app.services import compliance
from shared.services.errors import ApiError

router = APIRouter(prefix="/api/v1", tags=["Compliance link"], dependencies=[Depends(allowed)])
Role = Annotated[str, Depends(allowed)]


@router.get("/compliance", response_model=ComplianceRead)
def get_compliance(session: Db):
    """The newest copy, with the risks linked to every control."""
    if (now := compliance.current(session)) is None:
        raise ApiError(404, "NOT_FOUND", "No compliance file received yet")
    return now


@router.post("/compliance/refresh", status_code=201, response_model=ImportRead)
def refresh(request: Request, session: Db, role: Role):
    """Read `/export.json` from the address in COMPLIANCE_URL and save a copy."""
    return compliance.store(session, source.fetch(), "service", role, request.state.request_id)


@router.post("/compliance/file", status_code=201, response_model=ImportRead)
def upload(request: Request, session: Db, role: Role,
           file: Annotated[UploadFile, File(description="compliance_export.json")]):
    return compliance.store(session, source.parse(file.file.read(source.MAX_BYTES + 1)), "file",
                            role, request.state.request_id)


@router.get("/risks/{risk_id}/controls", response_model=list[RiskControlRead])
def risk_controls(risk_id: UUID, session: Db):
    return compliance.for_risk(session, risk_id)


@router.post("/risks/{risk_id}/controls", response_model=list[RiskControlRead])
def link_control(risk_id: UUID, body: ControlLink, request: Request, session: Db, role: Role):
    """Changes no risk level."""
    compliance.link(session, risk_id, body.control_id, role, request.state.request_id)
    return compliance.for_risk(session, risk_id)


@router.delete("/risks/{risk_id}/controls/{control_id}", response_model=list[RiskControlRead])
def unlink_control(risk_id: UUID, control_id: str, request: Request, session: Db, role: Role):
    compliance.unlink(session, risk_id, control_id, role, request.state.request_id)
    return compliance.for_risk(session, risk_id)
