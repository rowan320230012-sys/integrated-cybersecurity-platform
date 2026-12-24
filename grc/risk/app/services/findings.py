"""Verified Red findings raise inherent risk (M10-03)."""
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from grc.risk.app.db.models import AuditLog, FindingRecord, Risk, RiskAssessment, RiskFinding
from grc.risk.app.ingestion.fixtures import load_assets
from grc.risk.app.schemas.finding import FindingOutcome, RiskChange
from grc.risk.app.services import assessments
from grc.risk.app.services.risk_register import get_risk
from shared.models.finding import Finding
from shared.services.errors import ApiError


def receive(session: Session, finding: Finding, role: str, request_id: str) -> FindingOutcome:
    if not finding.verified or not finding.verification_method.strip():
        raise ApiError(422, "UNVERIFIED_FINDING",
                       "Only verified findings with a verification_method are accepted")
    if finding.asset_id not in load_assets():
        raise ApiError(422, "UNKNOWN_ASSET", f"Unknown asset_id: {finding.asset_id}")
    data = finding.model_dump(mode="json")
    if known := _known(session, finding.finding_id, data):
        return known
    row = FindingRecord(finding_id=finding.finding_id, asset_id=finding.asset_id,
                        stride=finding.stride.value, detected_at=finding.detected_at, data=data)
    session.add_all([row, AuditLog(role=role, action="finding.receive",
                                   entity_id=finding.finding_id, request_id=request_id)])
    try:
        session.flush()
    except IntegrityError:  # the same finding arrived twice at the same moment
        session.rollback()
        if known := _known(session, finding.finding_id, data):
            return known
        raise
    matching = session.scalars(
        select(Risk.risk_id).where(Risk.asset_id == row.asset_id, Risk.stride == row.stride)
        .order_by(Risk.risk_id)).all()  # fixed order, so two requests cannot block each other
    changes = [_link(session, risk_id, finding.finding_id, role, request_id)
               for risk_id in matching]
    session.commit()
    return FindingOutcome(finding_id=finding.finding_id, duplicate=False, changes=changes)


def link_by_hand(session: Session, risk_id: UUID, finding_id: UUID, role: str,
                 request_id: str) -> RiskChange:
    risk = get_risk(session, risk_id)
    finding = session.get(FindingRecord, finding_id)
    if finding is None:
        raise ApiError(404, "NOT_FOUND", "Unknown finding_id")
    if finding.asset_id != risk.asset_id:
        raise ApiError(422, "DIFFERENT_ASSET", "The finding and the risk are on different assets")
    change = _link(session, risk_id, finding_id, role, request_id)
    session.commit()
    return change


def link_existing(session: Session, risk: Risk, role: str, request_id: str) -> None:
    """A new risk also gets the findings that arrived before it."""
    for finding_id in session.scalars(
            select(FindingRecord.finding_id).where(FindingRecord.asset_id == risk.asset_id,
                                                   FindingRecord.stride == risk.stride)).all():
        _link(session, risk.risk_id, finding_id, role, request_id)


def list_findings(session: Session, unlinked: bool, limit: int, offset: int):
    rows = select(FindingRecord).options(selectinload(FindingRecord.links)).order_by(
        FindingRecord.received_at.desc(), FindingRecord.finding_id).limit(limit).offset(offset)
    if unlinked:
        rows = rows.where(~FindingRecord.links.any())
    return session.scalars(rows).all()


def _known(session: Session, finding_id: UUID, data: dict) -> FindingOutcome | None:
    row = session.get(FindingRecord, finding_id)
    if row is None:
        return None
    if row.data != data:
        raise ApiError(409, "CONFLICT", f"finding_id {finding_id} exists with other content")
    return FindingOutcome(finding_id=finding_id, duplicate=True, changes=[])


def _link(session: Session, risk_id: UUID, finding_id: UUID, role: str,
          request_id: str) -> RiskChange:
    """Link once, then recompute from the last human assessment plus all evidence."""
    assessments.lock(session, risk_id)
    last = assessments.latest(session, risk_id)
    before = last.inherent_level if last else None
    if session.get(RiskFinding, (risk_id, finding_id)):
        return RiskChange(risk_id=risk_id, before=before, after=before)
    session.add_all([RiskFinding(risk_id=risk_id, finding_id=finding_id),
                     AuditLog(role=role, action="risk.link_finding", entity_id=risk_id,
                              request_id=request_id)])
    session.flush()
    after: RiskAssessment | None = None
    if last:
        after = assessments.add_row(
            session, risk_id, last.method, last.inputs,
            f"Automatic: recalculated after verified finding {finding_id}", role, request_id)
    return RiskChange(risk_id=risk_id, before=before, after=after and after.inherent_level)
