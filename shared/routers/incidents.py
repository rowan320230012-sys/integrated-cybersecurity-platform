"""API-04: incidents and containment (M01-05)."""
from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response
from pydantic import ValidationError
from sqlalchemy.orm import Session

from shared.database import db
from shared.models.common import UtcTime
from shared.models.incident import Incident, IncidentUpdate
from shared.routers.exercises import audit
from shared.services import auditlog
from shared.services.asset_registry import load_assets
from shared.services.auth import current_role, require
from shared.services.errors import ApiError
from shared.services.notify import queue
from shared.services.records import check_references, query

router = APIRouter(prefix="/api/v1/incidents", tags=["API-04 Incidents"])


def metrics_and_warnings(incident: Incident) -> tuple[dict, list[str]]:
    """Times computed from timestamps win over the numbers the sender typed."""
    data, warnings = incident.model_dump(mode="json"), []
    for name, start, end in (
            ("mttd_sec", incident.first_event_at, incident.detected_at),
            ("mttc_sec", incident.detected_at, incident.contained_at),
            ("mttr_sec", incident.detected_at, incident.resolved_at)):
        if start and end:
            value = (end - start).total_seconds()
            sent = data[name]
            if sent is not None and abs(sent - value) > 1:
                warnings.append(f"{name}: sent {sent}, timestamps give {value}")
            data[name] = value
    tier = load_assets()[incident.asset_id].criticality_tier
    containment = incident.containment
    if containment.tier != tier:
        warnings.append(f"containment.tier is {containment.tier}, the registry says {tier}")
    if tier <= 2 and containment.status.value == "executed" and not containment.approved_by:
        warnings.append("containment on a Tier 1/2 asset was executed without approved_by")
    return data, warnings


def present(data: dict) -> dict:
    """Empty values dropped, so an incident stored before the optional fields existed still
    counts as identical to the same incident sent again now."""
    return {key: value for key, value in data.items() if value is not None}


def unknown_findings(session: Session, incident: Incident) -> list[str]:
    """Linked findings may arrive later, so an unknown one is a warning, not an error."""
    return [f"related_finding_ids: {fid} is not stored (yet)"
            for fid in incident.related_finding_ids or []
            if session.get(db.Finding, str(fid)) is None]


@router.post("", status_code=201, dependencies=[Depends(auditlog.serialize_writes)])
def post_incident(incident: Incident, request: Request, response: Response,
                  role: str = Depends(require("soc_analyst", "admin")),
                  session: Session = Depends(db.get_session)):
    check_references(session, incident.asset_id, incident.exercise_run_id)
    data, warnings = metrics_and_warnings(incident)
    warnings += unknown_findings(session, incident)
    key = str(incident.incident_id)
    existing = session.get(db.Incident, key)
    if existing:
        if present(existing.data) != present(data):
            raise ApiError(409, "CONFLICT", "incident_id exists with other content; use PATCH")
        response.status_code = 200  # duplicate delivery
    else:
        session.add(db.Incident(
            record_id=key, asset_id=str(incident.asset_id),
            run_id=data["exercise_run_id"], data=data,
            detected_at=db.sortable(incident.detected_at),
            received_at=db.sortable(db.datetime.now(db.timezone.utc))))
        audit(session, request, role, "incident.create", key)
        queue(session, "incident", data)
        session.commit()
    return {"incident": data, "warnings": warnings}


@router.patch("/{incident_id}", dependencies=[Depends(auditlog.serialize_writes)])
def update_incident(incident_id: UUID, change: IncidentUpdate, request: Request,
                    role: str = Depends(require("soc_analyst", "admin")),
                    session: Session = Depends(db.get_session)):
    """Add containment or resolution after the first report."""
    row = session.get(db.Incident, str(incident_id))
    if row is None:
        raise ApiError(404, "NOT_FOUND", "Unknown incident_id")
    updates = change.model_dump(mode="json", exclude_none=True)
    updates.setdefault("updated_at", db.utc_now())  # every change is stamped, so readers can order them
    merged = {**row.data, **updates}
    if "contained_at" in updates:
        merged["mttc_sec"] = None
    if "resolved_at" in updates:
        merged["mttr_sec"] = None
    try:
        incident = Incident.model_validate(merged)
    except ValidationError as exc:
        raise ApiError(422, "VALIDATION_ERROR", exc.errors()[0]["msg"])
    data, warnings = metrics_and_warnings(incident)
    warnings += unknown_findings(session, incident)
    row.data = data
    row.received_at = db.sortable(db.datetime.now(db.timezone.utc))  # GRC polls again
    audit(session, request, role, "incident.update", str(incident_id))
    queue(session, "incident", data)
    session.commit()
    return {"incident": data, "warnings": warnings}


@router.get("", dependencies=[Depends(current_role)])
def list_incidents(run_id: UUID | None = None, asset_id: UUID | None = None,
                   since: UtcTime | None = None, session: Session = Depends(db.get_session)):
    return [r.data for r in query(session, db.Incident, run_id, asset_id, since)]
