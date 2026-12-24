"""Findings: the webhook (M10-03) and the CISO's view."""
import hmac
import os
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response, Security

from grc.risk.app.api.risks import Db, Limit, Offset, allowed
from grc.risk.app.schemas.finding import (FindingOutcome, FindingRead, LinkCreate, PatchCreate,
                                          PatchOutcome, RiskChange)
from grc.risk.app.services import findings, patches
from shared.models.finding import Finding
from shared.services.auth import current_role, header


def webhook_sender(key: Annotated[str | None, Security(header)] = None) -> str:
    """The webhook key, or an admin who sends a sample by hand in standalone mode."""
    expected = os.getenv("GRC_WEBHOOK_KEY")
    if key and expected and hmac.compare_digest(key.encode(), expected.encode()):
        return "webhook"
    role = current_role(key)
    if role != "admin":
        raise HTTPException(403, f"Role {role} is not allowed to do this")
    return role


webhooks = APIRouter(prefix="/webhooks", tags=["Webhooks"])
router = APIRouter(prefix="/api/v1", tags=["Findings"], dependencies=[Depends(allowed)])


@webhooks.post("/finding", status_code=201, response_model=FindingOutcome)
def receive_finding(finding: Finding, request: Request, response: Response, session: Db,
                    role: Annotated[str, Depends(webhook_sender)]):
    outcome = findings.receive(session, finding, role, request.state.request_id)
    if outcome.duplicate:
        response.status_code = 200
    return outcome


@router.get("/findings", response_model=list[FindingRead])
def list_findings(session: Db, unlinked: bool = False, limit: Limit = 50, offset: Offset = 0):
    """`unlinked=true` shows the findings that match no risk and need a person."""
    return findings.list_findings(session, unlinked, limit, offset)


@router.post("/findings/{finding_id}/patch", status_code=201, response_model=PatchOutcome)
def record_patch_check(finding_id: UUID, body: PatchCreate, request: Request, session: Db,
                       role: Annotated[str, Depends(allowed)]):
    """Record the retest of a finding after a patch. Only residual risk can change."""
    return patches.record(session, finding_id, body, role, request.state.request_id)


@router.post("/risks/{risk_id}/findings", response_model=RiskChange)
def link_finding(risk_id: UUID, body: LinkCreate, request: Request, session: Db,
                 role: Annotated[str, Depends(allowed)]):
    return findings.link_by_hand(session, risk_id, body.finding_id, role,
                                 request.state.request_id)
