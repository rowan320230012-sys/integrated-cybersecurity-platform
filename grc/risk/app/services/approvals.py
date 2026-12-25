"""CISO sign-off (M11-03). Risk acceptances and policy exceptions stay
PENDING_CISO_APPROVAL until a CISO signs. `decide` is the only way out of that state."""
from datetime import date
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from grc.risk.app.config import signing_key
from grc.risk.app.db.models import Approval, AuditLog, Risk, utc_now
from grc.risk.app.domain.seal import make_seal, seal_matches
from grc.risk.app.schemas.treatment import (PENDING, ApprovalRead, DecisionCreate,
                                            ExceptionCreate)
from grc.risk.app.services.bia import get_asset
from shared.services.errors import ApiError

SEALED = ("approval_id", "kind", "asset_id", "treatment_id", "request", "status",
          "requested_role", "requested_at", "approver_name", "rationale", "decided_role",
          "decided_at", "levels")


def not_in_the_past(day: date) -> None:
    if day < utc_now().date():
        raise ApiError(422, "DATE_IN_THE_PAST", f"{day} is in the past")


def request_exception(session: Session, data: ExceptionCreate, role: str,
                      request_id: str) -> Approval:
    get_asset(data.asset_id)
    not_in_the_past(data.valid_until)
    row = Approval(kind="policy_exception", asset_id=data.asset_id, requested_role=role,
                   request=data.model_dump(mode="json", exclude={"asset_id"}), status=PENDING)
    session.add(row)
    session.flush()
    session.add(AuditLog(role=role, action="approval.request", entity_id=row.approval_id,
                         request_id=request_id))
    session.commit()
    return row


def decide(session: Session, approval_id: UUID, data: DecisionCreate, role: str,
           request_id: str) -> Approval:
    if role != "ciso":
        raise ApiError(403, "CISO_ONLY", "Only the CISO can sign this decision")
    row = get_approval(session, approval_id)
    if row.status != PENDING:
        raise ApiError(409, "ALREADY_DECIDED", f"This request is already {row.status}")
    key = signing_key()
    if key is None:
        raise ApiError(503, "SIGNING_KEY_MISSING",
                       "GRC_SIGNING_KEY is not set, so nothing can be signed. "
                       "Run scripts/make_signing_key.py and restart")
    if data.decision == "APPROVED":
        not_in_the_past(date.fromisoformat(row.request["valid_until"]))
    signed = {"status": data.decision, "approver_name": data.approver_name,
              "rationale": data.rationale, "decided_role": role, "decided_at": utc_now(),
              "levels": _levels(session, row)}
    signed["seal"] = make_seal(_content(row, signed), key)
    # The condition on status lets only one of two simultaneous decisions through.
    done = session.execute(update(Approval).values(**signed).where(
        Approval.approval_id == approval_id, Approval.status == PENDING)
        .execution_options(synchronize_session=False))
    if done.rowcount != 1:
        session.rollback()
        raise ApiError(409, "ALREADY_DECIDED", "This request was decided a moment ago")
    session.add(AuditLog(role=role, action=f"approval.{data.decision.lower()}",
                         entity_id=approval_id, request_id=request_id))
    session.commit()
    session.refresh(row)
    return row


def get_approval(session: Session, approval_id: UUID) -> Approval:
    row = session.get(Approval, approval_id)
    if row is None:
        raise ApiError(404, "NOT_FOUND", "Unknown approval_id")
    return row


def list_approvals(session: Session, status: str | None, limit: int, offset: int):
    """Waiting requests first, then the newest."""
    rows = select(Approval).order_by(Approval.status != PENDING, Approval.requested_at.desc(),
                                     Approval.approval_id).limit(limit).offset(offset)
    if status:
        rows = rows.where(Approval.status == status)
    return session.scalars(rows).all()


def view(session: Session, row: Approval) -> ApprovalRead:
    """The stored request plus what can be said about it now."""
    seal = _seal_status(row)
    in_force = (row.status == "APPROVED" and seal == "valid"
                and date.fromisoformat(row.request["valid_until"]) >= utc_now().date())
    fields = {name: getattr(row, name) for name in (*SEALED, "seal")}
    return ApprovalRead(**fields, seal_status=seal, in_force=in_force,
                        level_changed=_changed(row.levels, _levels(session, row)))


def _changed(signed: dict | None, now: dict) -> bool:
    """Requests signed before the other methods existed have no `method`."""
    return any(now.get(name) != value for name, value in (signed or {}).items())


def _seal_status(row: Approval) -> str:
    if row.status == PENDING:
        return "not_signed"
    key = signing_key()
    if key is None:
        return "cannot_check"
    # The acceptance must also still belong to the risk that was signed.
    moved = row.treatment and str(row.treatment.risk_id) != row.request["risk_id"]
    return "broken" if moved or not seal_matches(_content(row), key, row.seal) else "valid"


def _content(row: Approval, new: dict | None = None) -> dict:
    values = {name: (new or {}).get(name, getattr(row, name)) for name in SEALED}
    return {name: value if value is None or isinstance(value, (str, dict))
            else value.isoformat() if hasattr(value, "isoformat") else str(value)
            for name, value in values.items()}


def _levels(session: Session, row: Approval) -> dict:
    if row.treatment is None:
        return {}
    risk = session.get(Risk, row.treatment.risk_id, populate_existing=True)
    return {"method": risk.method, "inherent": risk.inherent_level,
            "residual": risk.residual_level}
