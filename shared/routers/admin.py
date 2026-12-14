"""Audit log viewer (M01-06)."""
from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from shared.database.db import AuditLog, get_session
from shared.services.auth import require

router = APIRouter(prefix="/api/v1/admin", tags=["Admin"])


@router.get("/audit", dependencies=[Depends(require("admin", "ciso"))])
def audit_log(limit: int = 100, session: Session = Depends(get_session)):
    rows = session.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit))
    return [{"at": r.at, "role": r.role, "action": r.action,
             "entity_id": r.entity_id, "request_id": r.request_id} for r in rows]
