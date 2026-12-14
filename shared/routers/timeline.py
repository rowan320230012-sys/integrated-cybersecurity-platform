"""Everything that happened in one exercise run, in time order."""
from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from shared.database import db
from shared.routers.exercises import find
from shared.services.auth import current_role
from shared.services.records import query

router = APIRouter(prefix="/api/v1/exercises", tags=["API-02 Exercises"])


@router.get("/{run_id}/timeline", dependencies=[Depends(current_role)])
def timeline(run_id: UUID, session: Session = Depends(db.get_session)):
    find(session, run_id)
    events = [{"type": kind, "detected_at": row.data["detected_at"], "data": row.data,
               "order": row.detected_at}
              for kind, table in (("finding", db.Finding), ("incident", db.Incident))
              for row in query(session, table, run_id=run_id)]
    events.sort(key=lambda e: e.pop("order"))
    return events
