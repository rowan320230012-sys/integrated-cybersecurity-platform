"""The story of one risk: finding, higher risk, containment, treatment, review.

Reads only, and makes no new score. Events are sorted by the time this system recorded them,
because that is the order in which the levels changed. The time an event happened comes from
the sender or a person, and is shown next to it.
"""
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from grc.risk.app.db.models import (AfterActionReview, AuditLog, FindingRecord, IncidentRecord,
                                    PatchCheck, RiskAssessment, RiskFinding, RiskIncident,
                                    Treatment)
from grc.risk.app.domain.methodologies import METHODS
from grc.risk.app.schemas.timeline import LevelStep, TimelineEvent, TimelineRead
from grc.risk.app.services import aar, approvals
from grc.risk.app.services.risk_register import get_risk

BROKEN = "The seal does not match: this was changed after it was signed."


def read(session: Session, risk_id: UUID) -> TimelineRead:
    risk = get_risk(session, risk_id)
    audit = _audit(session, [risk_id])
    created = next((row.role for row in audit if row.action == "risk.create"), None)
    events = [TimelineEvent(at=risk.created_at, kind="risk", title="Risk added to the register",
                            detail=risk.description, role=created),
              *_findings(session, risk_id), *_incidents(session, risk_id), *_controls(audit),
              *_treatments(session, risk_id), *_assessments(session, risk_id)]
    # sorted() keeps the order above for equal times: a cause stays before the new level.
    return TimelineRead(risk_id=risk_id, events=sorted(events, key=lambda event: event.at))


def _audit(session: Session, ids: list[UUID]) -> list[AuditLog]:
    return list(session.scalars(select(AuditLog).where(AuditLog.entity_id.in_(ids))
                                .order_by(AuditLog.id)))


def _findings(session: Session, risk_id: UUID):
    for row, linked_at in session.execute(
            select(FindingRecord, RiskFinding.linked_at).join(RiskFinding)
            .where(RiskFinding.risk_id == risk_id).order_by(FindingRecord.finding_id)).all():
        title = row.data["title"]
        yield TimelineEvent(
            at=linked_at, kind="finding", title=f"Verified finding linked: {title}",
            detail=f"{row.data['cwe']}, {row.data['mitre_attack_id']}. "
                   f"Verified by: {row.data['verification_method']}",
            happened_at=row.detected_at)
        for check in session.scalars(select(PatchCheck).where(
                PatchCheck.finding_id == row.finding_id).order_by(PatchCheck.id)):
            result = "passed" if check.result == "verified" else "failed, still open"
            yield TimelineEvent(at=check.created_at, kind="patch", role=check.role,
                                title=f"Patch retest {result}: {title}", detail=check.evidence,
                                happened_at=check.checked_at)


def _incidents(session: Session, risk_id: UUID):
    rows = session.execute(
        select(IncidentRecord, RiskIncident.linked_at).join(RiskIncident)
        .where(RiskIncident.risk_id == risk_id).order_by(IncidentRecord.incident_id)).all()
    audit = _audit(session, [row.incident_id for row, _ in rows])
    for row, linked_at in rows:
        name = row.data["alert_type"].replace("_", " ")
        # Only the newest state of an incident is stored, so the text says that it is the newest.
        action = row.data["containment"]["action"].replace("_", " ")
        yield TimelineEvent(
            at=linked_at, kind="incident", title=f"Incident linked: {name}",
            detail=f"{row.mitre_attack_id}. Newest known containment: {action}, "
                   f"{row.containment_status.replace('_', ' ')}", happened_at=row.detected_at)
        for change in audit:
            if (change.entity_id == row.incident_id and change.action == "incident.updated"
                    and change.at > linked_at):
                yield TimelineEvent(at=change.at, kind="incident", role=change.role,
                                    title=f"Incident updated by the sender: {name}")
        for review in session.scalars(select(AfterActionReview).where(
                AfterActionReview.incident_id == row.incident_id)
                .order_by(AfterActionReview.version)):
            page = f"/ui/reviews/{review.aar_id}"
            text = f"After-action review, version {review.version}"
            yield TimelineEvent(at=review.created_at, kind="review", role=review.role, page=page,
                                title=f"{text}, written: {name}")
            if review.signed_at:
                broken = aar.view(session, review).seal_status == "broken"
                yield TimelineEvent(
                    at=review.signed_at, kind="review", role=review.signed_role, page=page,
                    title=f"{text}, signed by {review.signer_name}",
                    detail=BROKEN if broken else review.sign_rationale)


def _controls(audit: list[AuditLog]):
    """From the audit log, because a removed link is no longer in its table."""
    for row in audit:
        action, _, control = row.action.partition(":")
        if action in ("risk.link_control", "risk.unlink_control"):
            done = "linked" if action == "risk.link_control" else "link removed"
            yield TimelineEvent(at=row.at, kind="control", role=row.role,
                                title=f"Compliance control {done}: {control}")


def _treatments(session: Session, risk_id: UUID):
    rows = session.scalars(select(Treatment).where(Treatment.risk_id == risk_id)
                           .order_by(Treatment.created_at, Treatment.treatment_id)).all()
    audit = _audit(session, [row.treatment_id for row in rows])
    for row in rows:
        plan, signed = row.plan, row.approval
        name = next((plan[key] for key in ("safeguard", "third_party", "activity_to_stop")
                     if key in plan), None)
        text = row.strategy.capitalize() + (f": {name}" if name else "")
        page = f"/ui/approvals/{signed.approval_id}" if signed else None
        yield TimelineEvent(
            at=row.created_at, kind="treatment", role=row.role, page=page,
            title="Acceptance requested from the CISO" if signed else f"Treatment planned. {text}",
            detail=plan.get("reason") if signed else None)
        for change in audit:
            status = change.action.removeprefix("treatment.")
            if change.entity_id == row.treatment_id and status in ("in_progress", "completed",
                                                                   "cancelled"):
                yield TimelineEvent(
                    at=change.at, kind="treatment", role=change.role,
                    title=f"Treatment {'started' if status == 'in_progress' else status}. {text}")
        if signed and signed.decided_at:
            broken = approvals.view(session, signed).seal_status == "broken"
            yield TimelineEvent(
                at=signed.decided_at, kind="decision", role=signed.decided_role, page=page,
                title=f"Acceptance {signed.status.lower()} by {signed.approver_name}",
                detail=BROKEN if broken else signed.rationale)


def _assessments(session: Session, risk_id: UUID):
    last = None
    for row in session.scalars(select(RiskAssessment).where(RiskAssessment.risk_id == risk_id)
                               .order_by(RiskAssessment.id)):
        # Levels of different methods cannot be compared.
        same = last if last and last.method == row.method else None
        yield TimelineEvent(
            at=row.created_at, kind="assessment", role=row.role, detail=row.rationale,
            title=f"Risk {'assessed again' if same else 'assessed'}. "
                  f"{METHODS[row.method].CONFIG['name']}",
            inherent=LevelStep(before=same and same.inherent_level, after=row.inherent_level),
            residual=LevelStep(before=same and same.residual_level, after=row.residual_level))
        last = row
