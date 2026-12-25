"""Company controls from the compliance part, next to our risks.

A person links a control to a risk. Neither the link nor the state of a control changes a risk
level: the SRS gives no rule for that (Q21).
"""
import re
from collections import defaultdict
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from grc.risk.app.db.models import (AfterActionReview, Approval, AuditLog, ComplianceExportRecord,
                                    FindingRecord, IncidentRecord, Risk, RiskControl, RiskFinding,
                                    Treatment, utc_now)
from grc.risk.app.domain.breach import REGIMES
from grc.risk.app.ingestion.fixtures import load_assets
from grc.risk.app.schemas.compliance import (ComplianceExport, ComplianceRead, ControlRead,
                                             HandedException, HandedFinding,
                                             HandedRecommendation, HandedRisk, RiskControlRead,
                                             RiskExport)
from grc.risk.app.services import aar, approvals, assessments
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


def for_duty(now: ComplianceRead | None, regime: str, source: str) -> list[ControlRead]:
    """The controls behind a breach notice: those that serve the article our rule names."""
    article = re.search(r"Article (\d+)", source)
    if now is None or article is None:
        return []
    wanted = f"{REGIMES[regime].standard} Art. {article[1]}"
    return [c for c in now.controls if wanted in c.clauses]


def policy_ids(now: ComplianceRead | None) -> list[str]:
    return sorted({d.policy for c in now.controls for d in c.documents}) if now else []


def recommendations(session: Session) -> list[HandedRecommendation]:
    """From the newest review of each incident. A signed one counts only while its seal is valid."""
    newest = {}
    for row in session.scalars(select(AfterActionReview).order_by(
            AfterActionReview.created_at, AfterActionReview.version)):
        newest[row.incident_id] = row
    return [HandedRecommendation(
        aar_id=row.aar_id, hostname=row.content["asset"]["hostname"], review_status=row.status,
        **{name: advice[name] for name in ("policy", "recommendation", "because")})
        for row in newest.values()
        if row.status == "DRAFT" or aar.view(session, row).seal_status == "valid"
        for advice in row.content["recommendations"]]


def handover(session: Session) -> RiskExport:
    """Facts only. The compliance part decides what they mean for its controls."""
    controls, plans = defaultdict(list), defaultdict(list)
    for row in session.scalars(select(RiskControl).order_by(RiskControl.control_id)):
        controls[row.risk_id].append(row.control_id)
    for row in session.scalars(select(Treatment).order_by(Treatment.created_at, Treatment.treatment_id)):
        plans[row.risk_id].append({"strategy": row.strategy, "state": row.state})
    signed = (approvals.view(session, row) for row in session.scalars(select(Approval).where(
        Approval.kind == "policy_exception", Approval.status == "APPROVED")
        .order_by(Approval.requested_at, Approval.approval_id)))
    hosts = load_assets()
    return RiskExport(
        generated_at=utc_now(),
        findings=[HandedFinding(finding=row.data, patch_status=row.patch_status)
                  for row in session.scalars(select(FindingRecord).order_by(FindingRecord.finding_id))],
        incidents=[row.data for row in session.scalars(
            select(IncidentRecord).order_by(IncidentRecord.incident_id))],
        risks=[HandedRisk(risk_id=r.risk_id, title=r.title, hostname=hosts[r.asset_id].hostname,
                          method=r.method, inherent_level=r.inherent_level,
                          residual_level=r.residual_level, control_ids=controls[r.risk_id],
                          treatments=plans[r.risk_id])
               for r in session.scalars(select(Risk).order_by(Risk.created_at, Risk.risk_id))],
        policy_exceptions=[HandedException(policy=a.request["policy"], valid_until=a.request["valid_until"],
                                           hostname=hosts[a.asset_id].hostname)
                           for a in signed if a.in_force],
        policy_recommendations=recommendations(session))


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
