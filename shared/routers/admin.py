"""Audit log viewer and checker (M01-06, E04-01)."""
from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from shared.database.db import AuditLog, get_session
from shared.services import auditlog, meter
from shared.services.auth import require

router = APIRouter(prefix="/api/v1/admin", tags=["Admin"])


@router.get("/audit", dependencies=[Depends(require("admin", "ciso"))])
def audit_log(limit: int = 100, session: Session = Depends(get_session)):
    rows = session.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit))
    return [{"id": r.id, "at": r.at, "role": r.role, "action": r.action,
             "entity_id": r.entity_id, "request_id": r.request_id,
             "prev_hash": r.prev_hash, "row_hash": r.row_hash} for r in rows]


@router.get("/audit/verify", dependencies=[Depends(require("admin", "ciso"))])
def verify_audit_log(session: Session = Depends(get_session)):
    """Walk the whole chain. `valid` is false if a row was changed or removed."""
    return auditlog.verify(session)


@router.get("/usage", dependencies=[Depends(require("admin"))])
def usage():
    """Calls, errors, response times and a synthetic cost estimate for each part of the API."""
    return meter.usage()
