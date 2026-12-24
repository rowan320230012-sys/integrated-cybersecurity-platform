"""Assess a risk with a chosen method. Every result is a new history row."""
from datetime import datetime
from uuid import UUID

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from grc.risk.app.db.models import (AuditLog, FindingRecord, IncidentRecord, Risk, RiskAssessment,
                                    RiskFinding, RiskIncident)
from grc.risk.app.domain.methodologies import METHODS
from grc.risk.app.schemas.assessment import AssessmentCreate
from grc.risk.app.services.risk_register import get_risk


def assess_risk(session: Session, risk_id: UUID, data: AssessmentCreate, role: str,
                request_id: str) -> RiskAssessment:
    lock_asset(session, get_risk(session, risk_id).asset_id)
    row = _add_row(session, risk_id, data.method, data.inputs.model_dump(mode="json"),
                   data.rationale, role, request_id)
    session.commit()
    return row


def recalculate(session: Session, risk_id: UUID, reason: str, role: str, request_id: str
                ) -> tuple[RiskAssessment | None, RiskAssessment | None]:
    """The assessment before and after. A new row is added only if the evidence changed."""
    session.flush()
    last = latest(session, risk_id)
    if last is None or _evidence_used(last.result) == _evidence_now(session, risk_id):
        return last, last
    return last, _add_row(session, risk_id, last.method, last.inputs, reason, role, request_id)


def _evidence(session: Session, risk_id: UUID) -> tuple[list[UUID], list[UUID], list[UUID]]:
    """Linked findings, linked incidents whose containment is executed and still holds, and
    the findings whose patch passed its latest retest."""
    findings = session.scalars(select(FindingRecord).join(RiskFinding)
                               .where(RiskFinding.risk_id == risk_id)
                               .order_by(FindingRecord.finding_id)).all()
    executed = session.scalars(select(IncidentRecord).join(RiskIncident)
                               .where(RiskIncident.risk_id == risk_id,
                                      IncidentRecord.containment_status == "executed")
                               .order_by(IncidentRecord.incident_id)).all()
    return ([finding.finding_id for finding in findings],
            [incident.incident_id for incident in executed if not _got_past(incident, findings)],
            [finding.finding_id for finding in findings if finding.patch_status == "verified"])


def _got_past(incident: IncidentRecord, findings) -> bool:
    """The same technique was proven again after the containment (team assumption, Q12).
    Without a containment time this cannot be known, so the containment still counts."""
    contained_at = incident.data["contained_at"]
    return contained_at is not None and any(
        finding.data["mitre_attack_id"] == incident.mitre_attack_id
        and finding.detected_at > datetime.fromisoformat(contained_at) for finding in findings)


def _evidence_now(session: Session, risk_id: UUID) -> set[str]:
    findings, contained, patched = _evidence(session, risk_id)
    return {*map(str, findings + contained), *(f"patched {item}" for item in patched)}


def _evidence_used(result: dict) -> set[str]:
    """Rows saved by earlier versions have fewer keys."""
    patch = (result.get("residual") or {}).get("patch") or {}
    changes = result.get("adjustments", []) + (result.get("residual") or {}).get("adjustments", [])
    return {item for change in changes
            for item in change.get("finding_ids", []) + change.get("incident_ids", [])} | {
        f"patched {item}" for item in patch.get("finding_ids", [])}


def _add_row(session: Session, risk_id: UUID, method_id: str, inputs: dict, rationale: str,
             role: str, request_id: str) -> RiskAssessment:
    """`inputs` are what a person chose. Evidence is applied fresh each time (ADR 0001)."""
    method = METHODS[method_id]
    result = method.assess(method.Inputs.model_validate(inputs),
                           *_evidence(session, risk_id)).model_dump(mode="json")
    row = RiskAssessment(
        risk_id=risk_id, method=method_id, method_version=method.CONFIG["version"],
        inputs=inputs, result=result, inherent_level=result["risk_level"],
        residual_level=result["residual"]["risk_level"],
        rationale=rationale, role=role)
    session.add_all([row, AuditLog(role=role, action="risk.assess", entity_id=risk_id,
                                   request_id=request_id)])
    session.flush()
    return row


def lock_asset(session: Session, asset_id: UUID) -> None:
    """One change at a time per asset, until commit. Events that arrive together for the same
    asset can then always see each other."""
    if session.get_bind().dialect.name == "postgresql":
        key = (asset_id.int >> 64) ^ (asset_id.int & (2**64 - 1))
        session.execute(select(func.pg_advisory_xact_lock(key - 2**63)))
    else:  # SQLite: any write, even one that changes nothing, takes its single write lock
        session.execute(update(Risk).where(Risk.asset_id == asset_id).values(asset_id=asset_id)
                        .execution_options(synchronize_session=False))


def latest(session: Session, risk_id: UUID) -> RiskAssessment | None:
    return session.scalars(select(RiskAssessment).where(RiskAssessment.risk_id == risk_id)
                           .order_by(RiskAssessment.id.desc()).limit(1)).first()


def history(session: Session, risk_id: UUID, limit: int, offset: int):
    """Newest first."""
    get_risk(session, risk_id)
    return session.scalars(
        select(RiskAssessment).where(RiskAssessment.risk_id == risk_id)
        .order_by(RiskAssessment.id.desc()).limit(limit).offset(offset)).all()
