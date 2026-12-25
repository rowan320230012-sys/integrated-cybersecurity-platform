"""Company controls from the compliance part, next to our risks.

A person links a control to a risk. Neither the link nor the state of a control changes a risk
level: the SRS gives no rule for that (Q21).
"""
from collections import defaultdict
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from grc.risk.app.db.models import AuditLog, ComplianceExportRecord, FindingRecord, RiskControl, RiskFinding
from grc.risk.app.schemas.compliance import (ComplianceExport, ComplianceRead, ControlRead,
                                             RiskControlRead)
from grc.risk.app.services import assessments
from grc.risk.app.services.history import save
from grc.risk.app.services.risk_register import get_risk
from shared.services.errors import ApiError


def store(session: Session, export: ComplianceExport, source: str, role: str,
          request_id: str) -> ComplianceExportRecord:
    row = ComplianceExportRecord(source=source, generated_at=export.generated_at, role=role,
                                 data=export.model_dump(mode="json", by_alias=True))
    return save(session, row, "compliance.import", lambda r: r.export_id, role, request_id)


def current(session: Session) -> ComplianceRead | None:
    """The file received last, with the risks linked to each control."""
    row = session.scalars(select(ComplianceExportRecord).order_by(
        ComplianceExportRecord.received_at.desc(), ComplianceExportRecord.export_id).limit(1)).first()
    if row is None:
        return None
    export = ComplianceExport.model_validate(row.data)
    risks = defaultdict(list)
    for link in session.scalars(select(RiskControl).order_by(RiskControl.linked_at)):
        risks[link.control_id].append(link.risk_id)
    traces = {t.control.control_id: t for t in export.traces}
    controls = []
    for control in export.controls:
        trace = traces.get(control.control_id)
        controls.append(ControlRead(
            **control.model_dump(), risk_ids=risks[control.control_id],
            clauses=[c.citation for c in trace.clauses] if trace else [],
            documents=trace.documents if trace else [], evidence=trace.evidence if trace else []))
    return ComplianceRead(export_id=row.export_id, source=row.source, generated_at=row.generated_at,
                          received_at=row.received_at, controls=controls, gaps=export.gaps)


def for_risk(session: Session, risk_id: UUID,
             now: ComplianceRead | None = None) -> list[RiskControlRead]:
    get_risk(session, risk_id)
    now = now or current(session)
    known = {c.control_id: c for c in now.controls} if now else {}
    return [RiskControlRead(control_id=link.control_id, linked_at=link.linked_at,
                            control=known.get(link.control_id))
            for link in session.scalars(select(RiskControl).where(RiskControl.risk_id == risk_id)
                                        .order_by(RiskControl.control_id))]


def suggestions(session: Session, risk_id: UUID, now: ComplianceRead | None) -> list[ControlRead]:
    """Controls that the compliance part calls failing because of a finding linked to this risk.
    The match is the same finding_id, not a guess from words. A person still decides."""
    if now is None:
        return []
    proven = {str(i) for i in session.scalars(
        select(FindingRecord.finding_id).join(RiskFinding).where(RiskFinding.risk_id == risk_id))}
    return [c for c in now.controls if risk_id not in c.risk_ids
            and any(e.type == "Red finding" and e.id.lower() in proven for e in c.evidence)]


def link(session: Session, risk_id: UUID, control_id: str, role: str, request_id: str) -> None:
    assessments.lock_asset(session, get_risk(session, risk_id).asset_id)
    now = current(session)
    if now is None or control_id not in {c.control_id for c in now.controls}:
        raise ApiError(422, "UNKNOWN_CONTROL", f"{control_id} is not in the newest compliance file")
    if session.get(RiskControl, (risk_id, control_id)) is None:
        session.add_all([RiskControl(risk_id=risk_id, control_id=control_id, role=role),
                         AuditLog(role=role, action=f"risk.link_control:{control_id}",
                                  entity_id=risk_id, request_id=request_id)])
    session.commit()


def unlink(session: Session, risk_id: UUID, control_id: str, role: str, request_id: str) -> None:
    assessments.lock_asset(session, get_risk(session, risk_id).asset_id)
    row = session.get(RiskControl, (risk_id, control_id))
    if row is None:
        raise ApiError(404, "NOT_FOUND", "This control is not linked to this risk")
    session.delete(row)  # the audit log keeps that it was there
    session.add(AuditLog(role=role, action=f"risk.unlink_control:{control_id}",
                         entity_id=risk_id, request_id=request_id))
    session.commit()
