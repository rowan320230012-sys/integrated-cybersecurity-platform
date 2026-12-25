"""Executed Blue containments lower residual risk (M10-04). Inherent risk never changes here."""
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from grc.risk.app.db.models import (AuditLog, FindingRecord, IncidentRecord, RiskFinding,
                                    RiskIncident, utc_now)
from grc.risk.app.ingestion.fixtures import load_assets
from grc.risk.app.schemas.incident import IncidentOutcome, ResidualChange
from grc.risk.app.services import assessments
from grc.risk.app.services.risk_register import get_risk
from shared.models.incident import Incident
from shared.services.errors import ApiError


def receive(session: Session, incident: Incident, role: str, request_id: str) -> IncidentOutcome:
    """The same incident_id comes again when the incident changes, so only identical
    repeats are ignored."""
    if incident.asset_id not in load_assets():
        raise ApiError(422, "UNKNOWN_ASSET", f"Unknown asset_id: {incident.asset_id}")
    assessments.lock_asset(session, incident.asset_id)
    data = incident.model_dump(mode="json")
    status = incident.containment.status.value
    row = session.get(IncidentRecord, incident.incident_id)
    if row is None:
        result = "created"
        row = IncidentRecord(incident_id=incident.incident_id, asset_id=incident.asset_id,
                             mitre_attack_id=incident.mitre_attack_id, containment_status=status,
                             detected_at=incident.detected_at, data=data)
        session.add(row)
        try:
            session.flush()
        except IntegrityError:  # same ID for another asset at the same moment
            session.rollback()
            raise ApiError(409, "CONFLICT", "incident_id is already being stored") from None
        for risk_id in _matching_risks(session, row):
            _link(session, risk_id, row.incident_id, role, request_id)
    elif row.data == data:
        return IncidentOutcome(incident_id=row.incident_id, result="duplicate", changes=[])
    elif (row.asset_id, row.mitre_attack_id) != (incident.asset_id, incident.mitre_attack_id):
        raise ApiError(409, "CONFLICT", "asset_id and mitre_attack_id of an incident cannot change")
    elif _is_older(data, row.data):
        session.add(AuditLog(role=role, action="incident.ignore_older",
                             entity_id=row.incident_id, request_id=request_id))
        session.commit()
        return IncidentOutcome(incident_id=row.incident_id, result="older_ignored", changes=[])
    else:
        result = "updated"
        row.data, row.containment_status, row.updated_at = data, status, utc_now()
    session.add(AuditLog(role=role, action=f"incident.{result}", entity_id=row.incident_id,
                         request_id=request_id))
    session.flush()
    linked = session.scalars(select(RiskIncident.risk_id).order_by(RiskIncident.risk_id)
                             .where(RiskIncident.incident_id == row.incident_id)).all()
    changes = [_recalculate(session, risk_id, row, role, request_id) for risk_id in linked]
    session.commit()
    return IncidentOutcome(incident_id=row.incident_id, result=result, changes=changes)


def link_by_hand(session: Session, risk_id: UUID, incident_id: UUID, role: str,
                 request_id: str) -> ResidualChange:
    risk = get_risk(session, risk_id)
    assessments.lock_asset(session, risk.asset_id)
    row = session.get(IncidentRecord, incident_id)
    if row is None:
        raise ApiError(404, "NOT_FOUND", "Unknown incident_id")
    if row.asset_id != risk.asset_id:
        raise ApiError(422, "DIFFERENT_ASSET", "The incident and the risk are on different assets")
    _link(session, risk_id, incident_id, role, request_id)
    change = _recalculate(session, risk_id, row, role, request_id)
    session.commit()
    return change


def link_matching(session: Session, risk_id: UUID, finding: FindingRecord, role: str,
                  request_id: str) -> None:
    """A newly linked finding also brings the incidents that arrived before it."""
    for incident_id in session.scalars(select(IncidentRecord.incident_id).where(
            IncidentRecord.asset_id == finding.asset_id,
            IncidentRecord.mitre_attack_id == finding.data["mitre_attack_id"])).all():
        _link(session, risk_id, incident_id, role, request_id)


def list_incidents(session: Session, unlinked: bool, limit: int, offset: int,
                   asset_id: UUID | None = None):
    rows = select(IncidentRecord).options(selectinload(IncidentRecord.links)).order_by(
        IncidentRecord.received_at.desc(), IncidentRecord.incident_id).limit(limit).offset(offset)
    if unlinked:
        rows = rows.where(~IncidentRecord.links.any())
    if asset_id:
        rows = rows.where(IncidentRecord.asset_id == asset_id)
    return session.scalars(rows).all()


def _matching_risks(session: Session, row: IncidentRecord):
    """The ATT&CK ID is compared here and not in SQL: PostgreSQL refuses to search JSON text
    that contains a NUL character."""
    pairs = session.execute(
        select(RiskFinding.risk_id, FindingRecord.data).join(FindingRecord)
        .where(FindingRecord.asset_id == row.asset_id)).all()
    return sorted({risk_id for risk_id, data in pairs
                   if data["mitre_attack_id"] == row.mitre_attack_id})


def _is_older(new: dict, stored: dict) -> bool:
    """M01 never removes these times once they are set, so a message without them is a late
    delivery of an older version. Other cases need an `updated_at` from M01 (Q9)."""
    return any(stored[name] and not new[name] for name in ("contained_at", "resolved_at"))


def _link(session: Session, risk_id: UUID, incident_id: UUID, role: str, request_id: str) -> None:
    if session.get(RiskIncident, (risk_id, incident_id)) is None:
        session.add_all([RiskIncident(risk_id=risk_id, incident_id=incident_id),
                         AuditLog(role=role, action="risk.link_incident", entity_id=risk_id,
                                  request_id=request_id)])
        session.flush()


def _recalculate(session: Session, risk_id: UUID, row: IncidentRecord, role: str,
                 request_id: str) -> ResidualChange:
    before, after = assessments.recalculate(
        session, risk_id, f"Automatic: recalculated after incident {row.incident_id}, "
        f"containment {row.containment_status}", role, request_id)
    return ResidualChange(risk_id=risk_id, inherent=after and after.inherent_level,
                          residual_before=before and before.residual_level,
                          residual_after=after and after.residual_level)
