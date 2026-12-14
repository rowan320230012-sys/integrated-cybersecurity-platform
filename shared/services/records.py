"""Storage rules shared by findings and incidents."""
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from shared.database.db import ExerciseRun, sortable
from shared.services.asset_registry import load_assets
from shared.services.errors import ApiError


def check_references(session: Session, asset_id: UUID, run_id: UUID | None) -> None:
    if asset_id not in load_assets():
        raise ApiError(422, "UNKNOWN_ASSET", f"Unknown asset_id: {asset_id}")
    if run_id is not None and session.get(ExerciseRun, str(run_id)) is None:
        raise ApiError(422, "UNKNOWN_RUN", f"Unknown exercise_run_id: {run_id}")


def query(session: Session, table, run_id=None, asset_id=None, since=None):
    """Ordered by when it happened. `since` uses arrival time, so late events are not missed."""
    rows = select(table).order_by(table.detected_at)
    if run_id:
        rows = rows.where(table.run_id == str(run_id))
    if asset_id:
        rows = rows.where(table.asset_id == str(asset_id))
    if since:
        rows = rows.where(table.received_at > sortable(since))
    return session.scalars(rows).all()
