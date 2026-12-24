"""Business impact analysis: recovery times per asset (M12-01)."""
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from grc.risk.app.db.models import AuditLog, BiaAssessment
from grc.risk.app.domain.bia import RecoveryTimes, check
from grc.risk.app.ingestion.fixtures import load_assets
from grc.risk.app.schemas.bia import BiaCreate, BiaCurrent
from shared.models.asset import Asset
from shared.services.errors import ApiError

TIMES = list(RecoveryTimes.model_fields)


def assess(session: Session, data: BiaCreate, role: str, request_id: str) -> BiaAssessment:
    """Save valid times as a new history row. Times that break the rule are never saved,
    but the attempt is audited."""
    get_asset(data.asset_id)
    timeline = check(data)
    if not timeline.valid:
        session.add(AuditLog(role=role, action="bia.refuse", entity_id=data.asset_id,
                             request_id=request_id))
        session.commit()
        raise ApiError(422, "RECOVERY_EXCEEDS_MTD",
                       f"RTO {data.rto_minutes} + WRT {data.wrt_minutes} = "
                       f"{timeline.recovery_minutes} minutes, which is "
                       f"{-timeline.margin_minutes} more than the MTD of {data.mtd_minutes}. "
                       "Nothing was saved.")
    row = BiaAssessment(**data.model_dump(), role=role)
    session.add_all([row, AuditLog(role=role, action="bia.assess", entity_id=data.asset_id,
                                   request_id=request_id)])
    session.commit()
    return row


def get_asset(asset_id: UUID) -> Asset:
    asset = load_assets().get(asset_id)
    if asset is None:
        raise ApiError(422, "UNKNOWN_ASSET", f"Unknown asset_id: {asset_id}")
    return asset


def current(session: Session) -> list[BiaCurrent]:
    """The newest assessment of every asset, or the shared registry's times if there is none."""
    newest = select(func.max(BiaAssessment.id)).group_by(BiaAssessment.asset_id)
    rows = {row.asset_id: row for row in session.scalars(
        select(BiaAssessment).where(BiaAssessment.id.in_(newest)))}
    result = []
    for asset in load_assets().values():
        origin = rows.get(asset.asset_id, asset)
        times = RecoveryTimes(**{name: getattr(origin, name) for name in TIMES})
        result.append(BiaCurrent(
            asset_id=asset.asset_id, hostname=asset.hostname, times=times, timeline=check(times),
            source="assessment" if asset.asset_id in rows else "registry"))
    return result


def history(session: Session, asset_id: UUID, limit: int, offset: int):
    """Newest first."""
    get_asset(asset_id)
    return session.scalars(
        select(BiaAssessment).where(BiaAssessment.asset_id == asset_id)
        .order_by(BiaAssessment.id.desc()).limit(limit).offset(offset)).all()
