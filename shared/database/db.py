"""Tables and sessions. SQLite for now; set DATABASE_URL to use Postgres later."""
import os
from datetime import datetime, timezone

from sqlalchemy import JSON, String, create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

engine = create_engine(os.getenv("DATABASE_URL", "sqlite:///m01.db"))


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Base(DeclarativeBase):
    pass


class ExerciseRun(Base):
    __tablename__ = "exercise_runs"
    run_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    name: Mapped[str]
    target_asset_ids: Mapped[list] = mapped_column(JSON)
    status: Mapped[str]
    started_at: Mapped[str]
    ended_at: Mapped[str | None]


class AuditLog(Base):
    """Append-only: the code only ever inserts. Each row is sealed with the seal of the row
    before it (see shared/services/auditlog.py), so a changed or removed row can be found."""
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[str]
    role: Mapped[str]
    action: Mapped[str]
    entity_id: Mapped[str]
    request_id: Mapped[str]
    prev_hash: Mapped[str | None] = mapped_column(String(64))
    row_hash: Mapped[str | None] = mapped_column(String(64))


class Finding(Base):
    __tablename__ = "findings"
    record_id: Mapped[str] = mapped_column(String(36), primary_key=True)  # finding_id
    asset_id: Mapped[str] = mapped_column(String(36), index=True)
    run_id: Mapped[str | None] = mapped_column(String(36), index=True)
    detected_at: Mapped[str]
    received_at: Mapped[str] = mapped_column(index=True)
    data: Mapped[dict] = mapped_column(JSON)


class Incident(Base):
    __tablename__ = "incidents"
    record_id: Mapped[str] = mapped_column(String(36), primary_key=True)  # incident_id
    asset_id: Mapped[str] = mapped_column(String(36), index=True)
    run_id: Mapped[str | None] = mapped_column(String(36), index=True)
    detected_at: Mapped[str]
    received_at: Mapped[str] = mapped_column(index=True)
    data: Mapped[dict] = mapped_column(JSON)


class Outbox(Base):
    """Notifications waiting to be delivered to GRC."""
    __tablename__ = "outbox"
    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str]                      # "finding" or "incident"
    payload: Mapped[dict] = mapped_column(JSON)
    attempts: Mapped[int] = mapped_column(default=0)
    next_try_at: Mapped[str]
    delivered_at: Mapped[str | None]


def sortable(moment: datetime) -> str:
    """Fixed-width UTC text, so that text order equals time order."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def init_db() -> None:
    Base.metadata.create_all(engine)
    add_missing_columns()


def add_missing_columns(bind=None) -> None:
    """Databases made by an earlier version have no seal columns; add them, keep every row.
    Old rows stay without a seal and are reported as 'before the chain' by the verify check."""
    bind = bind or engine
    have = {c["name"] for c in inspect(bind).get_columns("audit_log")}
    with bind.begin() as connection:
        for column in ("prev_hash", "row_hash"):
            if column not in have:
                connection.execute(text(f"ALTER TABLE audit_log ADD COLUMN {column} VARCHAR(64)"))


def get_session():
    with Session(engine) as session:
        yield session
