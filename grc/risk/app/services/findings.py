"""Verified Red findings raise inherent risk (M10-03)."""
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from grc.risk.app.db.models import AuditLog, FindingRecord, Risk, RiskFinding
from grc.risk.app.ingestion.fixtures import load_assets
from grc.risk.app.schemas.finding import FindingOutcome, RiskChange
from grc.risk.app.services import assessments, incidents
from grc.risk.app.services.risk_register import get_risk
from shared.models.finding import Finding
from shared.services.errors import ApiError


def receive(session: Session, finding: Finding, role: str, request_id: str) -> FindingOutcome:
    if not finding.verified or not finding.verification_method.strip():
        raise ApiError(422, "UNVERIFIED_FINDING",
                       "Only verified findings with a verification_method are accepted")
    if finding.asset_id not in load_assets():
        raise ApiError(422, "UNKNOWN_ASSET", f"Unknown asset_id: {finding.asset_id}")
    assessments.lock_asset(session, finding.asset_id)
    data = finding.model_dump(mode="json")
    if known := _known(session, finding.finding_id, data):
        return known
    row = FindingRecord(finding_id=finding.finding_id, asset_id=finding.asset_id,
                        stride=finding.stride.value, detected_at=finding.detected_at, data=data)
    session.add_all([row, AuditLog(role=role, action="finding.receive",
                                   entity_id=finding.finding_id, request_id=request_id)])
    try:
        session.flush()
    except IntegrityError:  # same ID for another asset at the same moment
        session.rollback()
        if known := _known(session, finding.finding_id, data):
            return known
        raise
    matching = session.scalars(
        select(Risk.risk_id).where(Risk.asset_id == row.asset_id, Risk.stride == row.stride)
        .order_by(Risk.risk_id)).all()
    changes = [_link(session, risk_id, row, role, request_id)
               for risk_id in matching]
    session.commit()
    return FindingOutcome(finding_id=finding.finding_id, duplicate=False, changes=changes)


def link_by_hand(session: Session, risk_id: UUID, finding_id: UUID, role: str,
                 request_id: str) -> RiskChange:
    risk = get_risk(session, risk_id)
    assessments.lock_asset(session, risk.asset_id)
    finding = session.get(FindingRecord, finding_id)
    if finding is None:
        raise ApiError(404, "NOT_FOUND", "Unknown finding_id")
    if finding.asset_id != risk.asset_id:
        raise ApiError(422, "DIFFERENT_ASSET", "The finding and the risk are on different assets")
    change = _link(session, risk_id, finding, role, request_id)
    session.commit()
    return change


def link_existing(session: Session, risk: Risk, role: str, request_id: str) -> None:
    """A new risk also gets the findings that arrived before it."""
    for finding in session.scalars(
            select(FindingRecord).where(FindingRecord.asset_id == risk.asset_id,
                                        FindingRecord.stride == risk.stride)).all():
        _link(session, risk.risk_id, finding, role, request_id)


def list_findings(session: Session, unlinked: bool, limit: int, offset: int,
                  asset_id: UUID | None = None):
    rows = select(FindingRecord).options(
        selectinload(FindingRecord.links), selectinload(FindingRecord.patch_checks)).order_by(
        FindingRecord.received_at.desc(), FindingRecord.finding_id).limit(limit).offset(offset)
    if unlinked:
        rows = rows.where(~FindingRecord.links.any())
    if asset_id:
        rows = rows.where(FindingRecord.asset_id == asset_id)
    return session.scalars(rows).all()


def _known(session: Session, finding_id: UUID, data: dict) -> FindingOutcome | None:
    row = session.get(FindingRecord, finding_id)
    if row is None:
        return None
    if row.data != data:
        raise ApiError(409, "CONFLICT", f"finding_id {finding_id} exists with other content")
    return FindingOutcome(finding_id=finding_id, duplicate=True, changes=[])


def _link(session: Session, risk_id: UUID, finding: FindingRecord, role: str,
          request_id: str) -> RiskChange:
    """Link once, then recompute from the last human assessment plus all evidence."""
    if session.get(RiskFinding, (risk_id, finding.finding_id)) is None:
        session.add_all([RiskFinding(risk_id=risk_id, finding_id=finding.finding_id),
                         AuditLog(role=role, action="risk.link_finding", entity_id=risk_id,
                                  request_id=request_id)])
        session.flush()
        incidents.link_matching(session, risk_id, finding, role, request_id)
    before, after = assessments.recalculate(
        session, risk_id, f"Automatic: recalculated after verified finding {finding.finding_id}",
        role, request_id)
    return RiskChange(risk_id=risk_id, before=before and before.inherent_level,
                      after=after and after.inherent_level)
