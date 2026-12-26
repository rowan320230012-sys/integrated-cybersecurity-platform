"""API-03: verified findings (M01-04)."""
from uuid import UUID

from fastapi import APIRouter, Body, Depends, Request, Response
from pydantic import ValidationError
from sqlalchemy.orm import Session

from shared.database import db
from shared.models.common import Severity, UtcTime
from shared.models.finding import Finding
from shared.routers.exercises import audit
from shared.services import auditlog
from shared.services.auth import current_role, require
from shared.services.errors import ApiError
from shared.services.notify import queue
from shared.services.records import check_references, query
from shared.services.sarif import findings_from_sarif

router = APIRouter(prefix="/api/v1/findings", tags=["API-03 Findings"])


def parse(items: list[dict]) -> list[Finding]:
    findings = []
    for number, item in enumerate(items):
        try:
            finding = Finding.model_validate(item)
        except ValidationError as exc:
            details = [{"field": f"{number}." + ".".join(str(p) for p in e["loc"]),
                        "problem": e["msg"]} for e in exc.errors()]
            raise ApiError(422, "VALIDATION_ERROR", "Finding failed validation", details)
        if not finding.verified or not finding.verification_method.strip():
            raise ApiError(422, "UNVERIFIED_FINDING",
                           "Only verified findings with a verification_method are accepted")
        findings.append(finding)
    return findings


@router.post("", status_code=201, dependencies=[Depends(auditlog.serialize_writes)])
def post_findings(request: Request, response: Response, body: dict = Body(...),
                  role: str = Depends(require("red_operator", "admin")),
                  session: Session = Depends(db.get_session)):
    """Accepts one JSON finding, or a SARIF 2.1.0 document. All or nothing."""
    findings = parse(findings_from_sarif(body) if "runs" in body else [body])
    stored, created = [], 0
    for finding in findings:
        data = finding.model_dump(mode="json")
        key = str(finding.finding_id)
        existing = session.get(db.Finding, key)
        if existing:
            if existing.data != data:
                raise ApiError(409, "CONFLICT", f"finding_id {key} exists with other content")
        else:
            check_references(session, finding.asset_id, finding.exercise_run_id)
            session.add(db.Finding(
                record_id=key, asset_id=str(finding.asset_id),
                run_id=data["exercise_run_id"], data=data,
                detected_at=db.sortable(finding.detected_at),
                received_at=db.sortable(db.datetime.now(db.timezone.utc))))
            session.flush()
            audit(session, request, role, "finding.create", key)
            queue(session, "finding", data)
            created += 1
        stored.append(data)
    session.commit()
    if not created:
        response.status_code = 200  # duplicate delivery
    return {"created": created, "duplicates": len(stored) - created, "findings": stored}


@router.get("", dependencies=[Depends(current_role)])
def list_findings(run_id: UUID | None = None, asset_id: UUID | None = None,
                  severity: Severity | None = None, since: UtcTime | None = None,
                  session: Session = Depends(db.get_session)):
    rows = [r.data for r in query(session, db.Finding, run_id, asset_id, since)]
    return [r for r in rows if severity is None or r["severity"] == severity.value]
