"""Controls and gaps from the compliance part (M08, M09), linked to risks by a person."""
import hmac
import os
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, File, HTTPException, Request, Security, UploadFile

from grc.risk.app.api.risks import Db, allowed
from grc.risk.app.ingestion import compliance as source
from grc.risk.app.schemas.compliance import (ComplianceRead, ControlLink, ImportRead, RiskControlRead,
                                             RiskExport)
from grc.risk.app.services import compliance, dashboard
from grc.risk.app.web.compliance_screens import give_our_data
from grc.risk.app.schemas.dashboard import DashboardRead
from shared.services.auth import current_role, header
from shared.services.errors import ApiError

router = APIRouter(prefix="/api/v1", tags=["Compliance link"], dependencies=[Depends(allowed)])
Role = Annotated[str, Depends(allowed)]


def compliance_reader(key: Annotated[str | None, Security(header)] = None) -> None:
    """The compliance part has its own key, which can read this one file and nothing else."""
    expected = os.getenv("GRC_COMPLIANCE_KEY")
    if key and expected and hmac.compare_digest(key.encode(), expected.encode()):
        return
    if (role := current_role(key)) not in ("ciso", "admin"):
        raise HTTPException(403, f"Role {role} is not allowed to do this")


evidence = APIRouter(prefix="/api/v1", tags=["Compliance link"],
                     dependencies=[Depends(compliance_reader)])


@evidence.get("/compliance/evidence", response_model=RiskExport)
def risk_export(session: Db):
    """Our findings, incidents, risks with their controls, and signed policy exceptions."""
    return compliance.handover(session)


@router.get("/dashboard", response_model=DashboardRead, tags=["Dashboard"])
def read_dashboard(session: Db):
    return dashboard.read(session)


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


@router.post("/compliance/sync", status_code=201, response_model=ImportRead)
def sync(request: Request, session: Db, role: Role):
    """Both ways with one button: the compliance part reads our file, then we read its file.
    In this order, so that its drift already counts our newest findings."""
    give_our_data()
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
