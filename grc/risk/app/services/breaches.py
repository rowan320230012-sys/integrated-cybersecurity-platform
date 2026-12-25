"""Breach cases, notification clocks and the CSIRT (M12-03)."""
from uuid import NAMESPACE_URL, UUID, uuid5

from pydantic import TypeAdapter
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from grc.risk.app.db.models import (AuditLog, BreachCase, BreachEvent, CsirtAssignment,
                                    IncidentRecord, utc_now)
from grc.risk.app.domain import breach
from grc.risk.app.domain.methodologies.common import load
from grc.risk.app.ingestion.fixtures import load_assets
from grc.risk.app.schemas.resilience import (BreachAssessment, BreachCreate, BreachEventRead,
                                             BreachRead, CaseClose, CsirtAssign, CsirtRead,
                                             IncidentBreachCreate, NoticeCreate)
from grc.risk.app.services import bia, history
from shared.models.common import UtcTime
from shared.services.errors import ApiError

CSIRT = load("csirt")


def create(session: Session, data: BreachCreate, role: str, request_id: str) -> BreachCase:
    bia.get_asset(data.asset_id)
    if data.aware_at > utc_now():
        raise ApiError(422, "DATE_IN_THE_FUTURE", "aware_at is in the future")
    if data.incident_id:
        incident = session.get(IncidentRecord, data.incident_id)
        if incident is None or incident.asset_id != data.asset_id:
            raise ApiError(422, "UNKNOWN_INCIDENT", "No such incident on this asset")
    case = BreachCase(**data.model_dump(exclude={"assessment"}), role=role)
    case.events = [BreachEvent(kind="assessed", role=role,
                               data=data.assessment.model_dump(mode="json"))]
    return history.save(session, case, "breach.open", lambda row: row.case_id, role, request_id)


def create_for_incident(session: Session, incident_id: UUID, data: IncidentBreachCreate,
                        role: str, request_id: str) -> BreachCase:
    incident = session.get(IncidentRecord, incident_id)
    if incident is None:
        raise ApiError(404, "NOT_FOUND", "Unknown incident_id")
    full = BreachCreate(asset_id=incident.asset_id, incident_id=incident_id, title=data.title,
                        aware_at=data.aware_at, assessment=data.assessment)
    return create(session, full, role, request_id)


def get(session: Session, case_id: UUID) -> BreachCase:
    row = session.get(BreachCase, case_id, populate_existing=True)
    if row is None:
        raise ApiError(404, "NOT_FOUND", "Unknown case_id")
    session.expire(row, ["events"])
    return row


def _open(session: Session, case_id: UUID) -> BreachCase:
    # The lock makes steps on one case wait for each other. SQLite already writes one at a time.
    session.scalar(select(BreachCase.case_id).where(BreachCase.case_id == case_id)
                   .with_for_update())
    case = get(session, case_id)
    if any(event.kind == "closed" for event in case.events):
        raise ApiError(409, "CASE_CLOSED", "This case is closed")
    return case


def assess(session: Session, case_id: UUID, data: BreachAssessment, role: str,
           request_id: str) -> BreachCase:
    """A new assessment replaces the last one; the old one stays in the history."""
    case = _open(session, case_id)
    gone = {event.duty.split(".")[0] for event in case.events if event.duty} - set(data.regimes)
    if gone:
        raise ApiError(409, "ALREADY_NOTIFIED",
                       f"A notice was already sent under {', '.join(sorted(gone))}")
    return _add(session, case, BreachEvent(kind="assessed", data=data.model_dump(mode="json")),
                "breach.assess", role, request_id)


def notify(session: Session, case_id: UUID, data: NoticeCreate, role: str,
           request_id: str) -> BreachCase:
    """Records a notice that a person sent. This service sends nothing itself."""
    case = _open(session, case_id)
    duty = next((d for r in breach.RULES.regimes if r.id == data.regime for d in r.duties
                 if d.id == data.duty), None)
    clock = next((c for c in _clocks(case) if (c.regime, c.duty) == (data.regime, data.duty)),
                 None)
    if duty is None or clock is None:
        raise ApiError(422, "NO_SUCH_DUTY", "This law or duty does not belong to this case")
    if clock.sent_at:
        raise ApiError(409, "ALREADY_NOTIFIED", "This notice is already recorded")
    if clock.starts_at is None:
        raise ApiError(409, "TOO_EARLY", f"First record the notice to: {duty.from_}")
    if not clock.starts_at <= data.sent_at <= utc_now():
        raise ApiError(422, "WRONG_TIME", "sent_at must be after the start of the clock and "
                                          "not in the future")
    late = clock.deadline and data.sent_at > clock.deadline
    if late and duty.reason_if_late and not data.late_reason:
        raise ApiError(422, "LATE_REASON_NEEDED", f"This notice is late. {duty.source} asks for "
                                                  "the reasons")
    event = BreachEvent(kind="notified", duty=f"{data.regime}.{data.duty}",
                        data=data.model_dump(mode="json"))
    try:
        return _add(session, case, event, "breach.notify", role, request_id)
    except IntegrityError:  # the same notice at the same moment
        session.rollback()
        raise ApiError(409, "ALREADY_NOTIFIED", "This notice is already recorded") from None


def close(session: Session, case_id: UUID, data: CaseClose, role: str,
          request_id: str) -> BreachCase:
    case = _open(session, case_id)
    waiting = [f"{c.regime_name}: {c.to}" for c in _clocks(case) if c.status in breach.OPEN]
    if waiting:
        raise ApiError(409, "OPEN_DUTIES", f"Still open: {'; '.join(waiting)}")
    return _add(session, case, BreachEvent(kind="closed", data=data.model_dump()),
                "breach.close", role, request_id)


def _add(session: Session, case: BreachCase, event: BreachEvent, action: str, role: str,
         request_id: str) -> BreachCase:
    event.role, event.case_id = role, case.case_id
    session.add_all([event, AuditLog(role=role, action=action, entity_id=case.case_id,
                                     request_id=request_id)])
    session.commit()
    return get(session, case.case_id)


def _assessment(case: BreachCase) -> BreachAssessment:
    return BreachAssessment.model_validate(
        [event for event in case.events if event.kind == "assessed"][-1].data)


def _clocks(case: BreachCase) -> list[breach.Clock]:
    facts, sent = _assessment(case), {}
    for event in case.events:
        if event.kind == "notified":
            sent[tuple(event.duty.split("."))] = TypeAdapter(UtcTime).validate_python(
                event.data["sent_at"])
    return breach.clocks(facts.regimes, case.aware_at, facts.risk_to_people,
                         facts.national_security, sent, utc_now())


def view(session: Session, case: BreachCase, people=None) -> BreachRead:
    clocks, closed = _clocks(case), any(event.kind == "closed" for event in case.events)
    people = csirt(session).people if people is None else people
    needed = {name for clock in clocks for name in CSIRT["escalation"].get(clock.status, [])}
    standards = {getattr(s, "value", s) for s in
                 load_assets()[case.asset_id].applicable_standards}
    return BreachRead(
        **{name: getattr(case, name) for name in ("case_id", "asset_id", "incident_id", "title",
                                                  "aware_at", "role", "created_at")},
        status="CLOSED" if closed else "OPEN", assessment=_assessment(case), clocks=clocks,
        suggested_regimes=[r.id for r in breach.RULES.regimes if r.standard in standards],
        call_now={} if closed else {
            label: f"{people[name].person} ({people[name].contact})" if people[name]
            else "Nobody assigned" for name, label in CSIRT["roles"].items() if name in needed},
        events=[BreachEventRead.model_validate(event) for event in case.events])


def list_cases(session: Session, limit: int, offset: int,
               incident_id: UUID | None = None) -> list[BreachRead]:
    rows = select(BreachCase).options(selectinload(BreachCase.events)).order_by(
        BreachCase.aware_at.desc(), BreachCase.case_id).limit(limit).offset(offset)
    if incident_id:
        rows = rows.where(BreachCase.incident_id == incident_id)
    people = csirt(session).people
    return [view(session, case, people) for case in session.scalars(rows)]


# --- CSIRT ---

def assign(session: Session, csirt_role: str, data: CsirtAssign, role: str, request_id: str):
    if data.person.casefold() == data.backup.casefold():
        raise ApiError(422, "SAME_PERSON", "The backup must be another person")
    row = CsirtAssignment(csirt_role=csirt_role, **data.model_dump(), role=role)
    history.save(session, row, "csirt.assign",
                 lambda _: uuid5(NAMESPACE_URL, f"csirt/{csirt_role}"), role, request_id)
    return csirt(session)


def csirt(session: Session) -> CsirtRead:
    newest = select(func.max(CsirtAssignment.id)).group_by(CsirtAssignment.csirt_role)
    rows = {row.csirt_role: row for row in session.scalars(
        select(CsirtAssignment).where(CsirtAssignment.id.in_(newest)))}
    people = {name: CsirtAssign(person=rows[name].person, contact=rows[name].contact,
                                backup=rows[name].backup) if name in rows else None
              for name in CSIRT["roles"]}
    return CsirtRead(**{name: CSIRT[name] for name in ("status", "legend", "roles", "activities",
                                                       "escalation")}, people=people,
                     gaps=[f"{label}: nobody assigned" for name, label in CSIRT["roles"].items()
                           if people[name] is None])
