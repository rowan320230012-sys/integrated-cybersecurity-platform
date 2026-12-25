"""Incidents: the webhook (M10-04) and the CISO's view."""
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response

from grc.risk.app.api.findings import webhook_sender
from grc.risk.app.api.risks import Db, Limit, Offset, allowed
from grc.risk.app.schemas.incident import (IncidentLinkCreate, IncidentOutcome, IncidentRead,
                                           ResidualChange)
from grc.risk.app.services import incidents
from shared.models.incident import Incident

webhooks = APIRouter(prefix="/webhooks", tags=["Webhooks"])
router = APIRouter(prefix="/api/v1", tags=["Incidents"], dependencies=[Depends(allowed)])


@webhooks.post("/incident", status_code=201, response_model=IncidentOutcome)
def receive_incident(incident: Incident, request: Request, response: Response, session: Db,
                     role: Annotated[str, Depends(webhook_sender)]):
    """201 for a new incident, 200 for an update, a repeat or an older version."""
    outcome = incidents.receive(session, incident, role, request.state.request_id)
    if outcome.result != "created":
        response.status_code = 200
    return outcome


@router.get("/incidents", response_model=list[IncidentRead])
def list_incidents(session: Db, unlinked: bool = False, limit: Limit = 50, offset: Offset = 0):
    """`unlinked=true` shows the incidents that match no risk and need a person."""
    return incidents.list_incidents(session, unlinked, limit, offset)


@router.post("/risks/{risk_id}/incidents", response_model=ResidualChange)
def link_incident(risk_id: UUID, body: IncidentLinkCreate, request: Request, session: Db,
                  role: Annotated[str, Depends(allowed)]):
    return incidents.link_by_hand(session, risk_id, body.incident_id, role,
                                  request.state.request_id)
