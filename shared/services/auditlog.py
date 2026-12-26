"""Tamper-evident audit log (M01-06, E04-01).

Every row carries `row_hash`, a seal over its own content and over the seal of the row before it
(`prev_hash`). If a row is changed, the seal no longer matches. If a row in the middle is removed,
the next row no longer points at its predecessor. `verify` walks the chain and reports the first
problem.

With AUDIT_HMAC_KEY set, the seal is an HMAC, so someone who can edit the database but does not
know the key cannot rebuild the chain after an edit. Without the key it is a plain SHA-256 chain,
which still catches careless edits but not a person who recomputes every later row.
If the key is added after some rows were already sealed without it, those first rows are reported
as `sealed_without_key` (they could be rebuilt by anyone). Once a keyed row appears, a row sealed
without the key is a problem.
Limits: removing the newest rows cannot be seen from the chain alone, so `verify` also returns the
head seal and the number of rows; write them down (for example in the report) to anchor the log.
"""
import hashlib
import hmac
import json
import os
import threading

from sqlalchemy import select
from sqlalchemy.orm import Session

from shared.database.db import AuditLog, utc_now

_write_lock = threading.Lock()


def serialize_writes():
    """One writer at a time, so two requests can never both extend the chain from the same row.
    Holds for one server process, which is how this project runs."""
    with _write_lock:
        yield


def _seal(prev: str | None, row_id: int, at: str, role: str, action: str,
          entity_id: str, request_id: str, keyed: bool = True) -> str:
    content = json.dumps([prev, row_id, at, role, action, entity_id, request_id]).encode()
    key = os.getenv("AUDIT_HMAC_KEY") if keyed else None
    if key:
        return hmac.new(key.encode(), content, hashlib.sha256).hexdigest()
    return hashlib.sha256(content).hexdigest()


def append(session: Session, role: str, action: str, entity_id: str, request_id: str) -> AuditLog:
    last = session.scalar(select(AuditLog).order_by(AuditLog.id.desc()).limit(1))
    row = AuditLog(at=utc_now(), role=role, action=action, entity_id=entity_id,
                   request_id=request_id, prev_hash=last.row_hash if last else None)
    session.add(row)
    session.flush()  # gives the row its id
    row.row_hash = _seal(row.prev_hash, row.id, row.at, role, action, entity_id, request_id)
    return row


def verify(session: Session) -> dict:
    rows = session.scalars(select(AuditLog).order_by(AuditLog.id)).all()
    previous, started, legacy, checked, problem = None, False, 0, 0, None
    key_set, keyed_seen, plain_start = bool(os.getenv("AUDIT_HMAC_KEY")), False, 0
    for row in rows:
        if row.row_hash is None:
            if started:
                problem = {"id": row.id, "reason": "this row has no seal, but earlier rows do"}
                break
            legacy += 1  # written before seals existed
            continue
        if row.prev_hash != previous:
            problem = {"id": row.id, "reason": "it does not follow the row before it: "
                       "a row was removed or changed"}
            break
        fields = (previous, row.id, row.at, row.role, row.action, row.entity_id, row.request_id)
        if hmac.compare_digest(_seal(*fields), row.row_hash):
            keyed_seen = keyed_seen or key_set
        elif key_set and not keyed_seen and hmac.compare_digest(_seal(*fields, keyed=False),
                                                                 row.row_hash):
            plain_start += 1  # sealed before the key was set; allowed only at the very start
        else:
            problem = {"id": row.id, "reason": "the content of this row does not match its seal"}
            break
        started, previous, checked = True, row.row_hash, checked + 1
    return {"valid": problem is None, "rows": len(rows), "checked": checked,
            "before_chain": legacy, "keyed": key_set, "sealed_without_key": plain_start,
            "head_seal": previous, "first_problem": problem}
