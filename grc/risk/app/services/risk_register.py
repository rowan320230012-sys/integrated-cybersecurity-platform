"""Risk register rules. Every change and its audit row are saved together."""
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from grc.risk.app.db.models import AuditLog, Risk
from grc.risk.app.ingestion.fixtures import load_assets
from grc.risk.app.schemas.risk import RiskCreate
from shared.services.errors import ApiError


def create_risk(session: Session, data: RiskCreate, role: str, request_id: str) -> Risk:
    # Imported here, because these modules import this one.
    from grc.risk.app.services import assessments, findings
    asset = load_assets().get(data.asset_id)
    if asset is None:
        raise ApiError(422, "UNKNOWN_ASSET", f"Unknown asset_id: {data.asset_id}")
    assessments.lock_asset(session, data.asset_id)
    risk = Risk(asset_id=data.asset_id, title=data.title, description=data.description,
                risk_owner=data.risk_owner or asset.business_owner,
                stride=data.stride.value if data.stride else None)
    session.add(risk)
    session.flush()  # creates risk_id
    session.add(AuditLog(role=role, action="risk.create", entity_id=risk.risk_id,
                         request_id=request_id))
    findings.link_existing(session, risk, role, request_id)
    session.commit()
    return risk


def get_risk(session: Session, risk_id: UUID) -> Risk:
    risk = session.get(Risk, risk_id)
    if risk is None:
        raise ApiError(404, "NOT_FOUND", "Unknown risk_id")
    return risk


def list_risks(session: Session, asset_id: UUID | None, limit: int, offset: int):
    rows = select(Risk).order_by(Risk.created_at, Risk.risk_id).limit(limit).offset(offset)
    if asset_id:
        rows = rows.where(Risk.asset_id == asset_id)
    return session.scalars(rows).all()


def list_audit(session: Session, limit: int, offset: int):
    return session.scalars(
        select(AuditLog).order_by(AuditLog.id.desc()).limit(limit).offset(offset)).all()
