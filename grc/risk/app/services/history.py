"""Small helpers shared by the M12 services: save with an audit row, retire once."""
from uuid import UUID

from sqlalchemy import update
from sqlalchemy.orm import Session

from grc.risk.app.db.models import AuditLog, utc_now
from shared.services.errors import ApiError


def save(session: Session, row, action: str, entity_id, role: str, request_id: str):
    """`entity_id` is a function of the row, because some IDs exist only after the insert."""
    session.add(row)
    session.flush()
    session.add(AuditLog(role=role, action=action, entity_id=entity_id(row),
                         request_id=request_id))
    session.commit()
    return row


def retire(session: Session, table, key, entity_id: UUID, action: str, role: str,
           request_id: str):
    done = session.execute(update(table).values(retired_at=utc_now()).where(
        key == entity_id, table.retired_at.is_(None)).execution_options(
        synchronize_session=False))
    if done.rowcount != 1:
        session.rollback()
        if session.get(table, entity_id) is None:
            raise ApiError(404, "NOT_FOUND", "Unknown ID")
        raise ApiError(409, "ALREADY_RETIRED", "It is already retired")
    session.add(AuditLog(role=role, action=action, entity_id=entity_id, request_id=request_id))
    session.commit()
    return session.get(table, entity_id, populate_existing=True)
