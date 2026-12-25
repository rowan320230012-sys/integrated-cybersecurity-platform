"""After-Action Reviews (M12-04). Written by rules from stored facts, signed by the CISO."""
from uuid import UUID

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from grc.risk.app.config import signing_key
from grc.risk.app.db.models import (AfterActionReview, AuditLog, FindingRecord, IncidentRecord,
                                    utc_now)
from grc.risk.app.domain import aar
from grc.risk.app.domain.seal import make_seal, seal_matches
from grc.risk.app.ingestion.fixtures import load_assets
from grc.risk.app.schemas.resilience import MeanTimes, ReviewCreate, ReviewRead, ReviewSign
from grc.risk.app.services import breaches, continuity, history, vendors
from shared.models.incident import Incident
from shared.services.errors import ApiError

SEALED = ("aar_id", "incident_id", "version", "content", "status", "role", "created_at",
          "signer_name", "sign_rationale", "signed_role", "signed_at")


def _incident(session: Session, incident_id: UUID) -> IncidentRecord:
    row = session.get(IncidentRecord, incident_id)
    if row is None:
        raise ApiError(404, "NOT_FOUND", "Unknown incident_id")
    return row


def create(session: Session, incident_id: UUID, data: ReviewCreate, role: str, request_id: str
           ) -> AfterActionReview:
    """Every call writes a new version. Older versions stay as they were."""
    row = _incident(session, incident_id)
    last = session.scalar(select(func.max(AfterActionReview.version)).where(
        AfterActionReview.incident_id == incident_id))
    review = AfterActionReview(incident_id=incident_id, version=(last or 0) + 1, role=role,
                               status="DRAFT", content=_content(session, row, data.notes))
    try:
        return history.save(session, review, "aar.create", lambda r: r.aar_id, role, request_id)
    except IntegrityError:
        session.rollback()
        raise ApiError(409, "CONFLICT", "Another version was written a moment ago") from None


def _tiers(session: Session) -> dict:
    return {row.asset_id: row for row in continuity.criticality(session)}


def _content(session: Session, row: IncidentRecord, notes: str | None) -> dict:
    incident, asset = Incident.model_validate(row.data), load_assets()[row.asset_id]
    tier = _tiers(session)[row.asset_id]
    times = {name: getattr(incident, name) for name in
             ("first_event_at", "detected_at", "contained_at", "resolved_at")}
    metrics = aar.measure(times, tier.effective_tier)
    differences = [
        f"{m.name.upper()}: Blue sent {sent} s, the times give {m.seconds} s" for m in metrics
        if m.seconds is not None and (sent := getattr(incident, f"{m.name}_sec")) is not None
        and abs(sent - m.seconds) > 1]
    findings = [f for f in session.scalars(select(FindingRecord).where(
        FindingRecord.asset_id == row.asset_id).order_by(FindingRecord.finding_id))
        if f.data["mitre_attack_id"] == row.mitre_attack_id]
    plan = next(iter(continuity.plan_history(session, row.asset_id, 1, 0)), None)
    suppliers = [v for v in vendors.list_vendors(session) if row.asset_id in v.asset_ids]
    cases = breaches.list_cases(session, 200, 0, row.incident_id)
    action = incident.containment
    found = {f"{m.name}_missed": [f"{m.name.upper()} {m.text}"] for m in metrics
             if m.result == "MISSED"}
    found["time_missing"] = [f"{m.name.upper()}: {m.text}" for m in metrics
                             if m.result == "NOT_AVAILABLE"]
    if action.status.value != "executed":
        found["not_contained"] = [f"{action.action}: {action.status.value}"]
    found["finding_open"] = [f.data["title"] for f in findings if f.patch_status != "verified"]
    if plan is None:
        found["plan_missing"] = [f"{asset.hostname} has no recovery plan"]
    else:
        found["plan_problem"] = [c.text for c in plan.result.checks if not c.passed]
    found["vendor_gap"] = [f"{v.name}: {'no SLA' if v.status == 'NO_SLA' else 'SLA with gaps'}"
                           for v in suppliers if v.status != "OK"]
    clocks = [(case, clock) for case in cases for clock in case.clocks]
    found["notice_problem"] = [f"{c.regime_name}, {c.to}: {c.status}" for _, c in clocks
                               if c.status in ("OVERDUE", "SENT_LATE")]
    found["csirt_gap"] = breaches.csirt(session).gaps
    return {
        "incident": row.data, "asset": {"hostname": asset.hostname, "owner": asset.business_owner,
                                        **tier.model_dump(mode="json", exclude={"hostname"})},
        "resolved": incident.resolved_at is not None,
        "timeline": [{"at": moment.isoformat(), "what": name.removesuffix("_at")}
                     for name, moment in times.items() if moment],
        "metrics": [m.model_dump() for m in metrics], "differences": differences,
        "targets_status": aar.RULES["status"],
        "findings": [{"finding_id": str(f.finding_id), "title": f.data["title"],
                      "patch_status": f.patch_status} for f in findings],
        "recovery_plan": plan and {"id": plan.id, "status": plan.result.status},
        "vendors": [{"name": v.name, "status": v.status} for v in suppliers],
        "notices": [{"case": case.title, "regime": c.regime_name, "to": c.to, "status": c.status,
                     "deadline": c.deadline and c.deadline.isoformat()} for case, c in clocks],
        "recommendations": aar.advice(found), "notes": notes}


def get(session: Session, aar_id: UUID) -> AfterActionReview:
    row = session.get(AfterActionReview, aar_id)
    if row is None:
        raise ApiError(404, "NOT_FOUND", "Unknown aar_id")
    return row


def list_reviews(session: Session, limit: int, offset: int, incident_id: UUID | None = None):
    rows = select(AfterActionReview).order_by(
        AfterActionReview.created_at.desc(), AfterActionReview.aar_id).limit(limit).offset(offset)
    if incident_id:
        rows = rows.where(AfterActionReview.incident_id == incident_id)
    return [view(session, row) for row in session.scalars(rows).all()]


def view(session: Session, row: AfterActionReview) -> ReviewRead:
    if row.status == "DRAFT":
        seal = "not_signed"
    elif (key := signing_key()) is None:
        seal = "cannot_check"
    else:
        seal = "valid" if seal_matches(_sealed(row), key, row.seal) else "broken"
    names = set(ReviewRead.model_fields) - {"seal_status", "incident_changed"}
    return ReviewRead(**{name: getattr(row, name) for name in names}, seal_status=seal,
                      incident_changed=_incident(session, row.incident_id).data
                      != row.content["incident"])


def _sealed(row: AfterActionReview, new: dict | None = None) -> dict:
    values = {name: (new or {}).get(name, getattr(row, name)) for name in SEALED}
    return {name: value if value is None or isinstance(value, (str, int, dict))
            else value.isoformat() if hasattr(value, "isoformat") else str(value)
            for name, value in values.items()}


def sign(session: Session, aar_id: UUID, data: ReviewSign, role: str, request_id: str
         ) -> AfterActionReview:
    if role != "ciso":
        raise ApiError(403, "CISO_ONLY", "Only the CISO can sign a review")
    row = get(session, aar_id)
    if row.status != "DRAFT":
        raise ApiError(409, "ALREADY_SIGNED", "This review is already signed")
    now = view(session, row)
    if not row.content["resolved"]:
        raise ApiError(409, "INCIDENT_NOT_RESOLVED",
                       "The incident is not resolved yet, so this is only an interim draft")
    newest = session.scalar(select(func.max(AfterActionReview.version)).where(
        AfterActionReview.incident_id == row.incident_id))
    if now.incident_changed or row.version != newest:
        raise ApiError(409, "OUTDATED", "Write a new version first: the incident changed or a "
                                        "newer version exists")
    key = signing_key()
    if key is None:
        raise ApiError(503, "SIGNING_KEY_MISSING",
                       "GRC_SIGNING_KEY is not set, so nothing can be signed. "
                       "Run scripts/make_signing_key.py and restart")
    signed = {"status": "SIGNED", "signer_name": data.signer_name,
              "sign_rationale": data.rationale, "signed_role": role, "signed_at": utc_now()}
    signed["seal"] = make_seal(_sealed(row, signed), key)
    # The condition on status lets only one of two simultaneous signatures through.
    done = session.execute(update(AfterActionReview).values(**signed).where(
        AfterActionReview.aar_id == aar_id, AfterActionReview.status == "DRAFT")
        .execution_options(synchronize_session=False))
    if done.rowcount != 1:
        session.rollback()
        raise ApiError(409, "ALREADY_SIGNED", "This review was signed a moment ago")
    session.add(AuditLog(role=role, action="aar.sign", entity_id=aar_id, request_id=request_id))
    session.commit()
    session.refresh(row)
    return row


def mean_times(session: Session) -> MeanTimes:
    """Means over every stored incident. Missing times are left out, not counted as zero."""
    tiers = _tiers(session)
    rows = session.scalars(select(IncidentRecord)).all()
    seconds, missed = {name: [] for name in aar.SPANS}, dict.fromkeys(aar.SPANS, 0)
    for row in rows:
        incident = Incident.model_validate(row.data)
        times = {name: getattr(incident, name) for span in aar.SPANS.values() for name in span}
        for metric in aar.measure(times, tiers[row.asset_id].effective_tier):
            if metric.seconds is not None:
                seconds[metric.name].append(metric.seconds)
                missed[metric.name] += metric.result == "MISSED"
    return MeanTimes(incidents=len(rows), missed_target=missed,
                     counted={name: len(items) for name, items in seconds.items()},
                     mean_seconds={name: sum(items) / len(items) if items else None
                                   for name, items in seconds.items()})
