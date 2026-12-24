"""Database tables. Each later module adds its own tables and migration."""
from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import (JSON, CheckConstraint, DateTime, ForeignKey, MetaData, String, Text,
                        TypeDecorator, event, select)
from sqlalchemy.orm import DeclarativeBase, Mapped, column_property, mapped_column, relationship

from grc.risk.app.domain.bia import RecoveryTimes, Timeline, check


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class UtcDateTime(TypeDecorator):
    """Always UTC with a time zone, also on SQLite, which drops the zone."""
    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("timestamp must have a time zone")
        return value.astimezone(timezone.utc)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention={
        "ix": "ix_%(table_name)s_%(column_0_name)s",
        "uq": "uq_%(table_name)s_%(column_0_name)s",
        "ck": "ck_%(table_name)s_%(constraint_name)s",
        "fk": "fk_%(table_name)s_%(column_0_name)s",
        "pk": "pk_%(table_name)s",
    })


class Risk(Base):
    """One risk register entry. Its scores are in RiskAssessment."""
    __tablename__ = "risks"
    risk_id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    asset_id: Mapped[UUID] = mapped_column(index=True)  # checked against M01's registry in code
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text)
    risk_owner: Mapped[str] = mapped_column(String(200))
    stride: Mapped[str | None] = mapped_column(String(50))  # used to match findings
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)


class AuditLog(Base):
    """Append-only for this code. Not tamper-evident: the database does not enforce it."""
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)
    role: Mapped[str] = mapped_column(String(50))
    action: Mapped[str] = mapped_column(String(50))
    entity_id: Mapped[UUID] = mapped_column(index=True)
    request_id: Mapped[str] = mapped_column(String(36))


class RiskAssessment(Base):
    """History: one row per assessment, never changed."""
    __tablename__ = "risk_assessments"
    id: Mapped[int] = mapped_column(primary_key=True)
    risk_id: Mapped[UUID] = mapped_column(ForeignKey("risks.risk_id"), index=True)
    method: Mapped[str] = mapped_column(String(50))
    method_version: Mapped[str] = mapped_column(String(50))
    inputs: Mapped[dict] = mapped_column(JSON)
    result: Mapped[dict] = mapped_column(JSON)
    inherent_level: Mapped[str] = mapped_column(String(50))
    residual_level: Mapped[str | None] = mapped_column(String(50))  # None: before M10-04
    rationale: Mapped[str] = mapped_column(Text)
    role: Mapped[str] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)


class FindingRecord(Base):
    """A verified Red finding, stored once per finding_id."""
    __tablename__ = "findings"
    finding_id: Mapped[UUID] = mapped_column(primary_key=True)
    asset_id: Mapped[UUID] = mapped_column(index=True)
    stride: Mapped[str] = mapped_column(String(50))
    detected_at: Mapped[datetime] = mapped_column(UtcDateTime)
    received_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)
    data: Mapped[dict] = mapped_column(JSON)
    links: Mapped[list["RiskFinding"]] = relationship()

    @property
    def risk_ids(self) -> list[UUID]:
        return [link.risk_id for link in self.links]


class RiskFinding(Base):
    """Which findings are evidence for which risk."""
    __tablename__ = "risk_findings"
    risk_id: Mapped[UUID] = mapped_column(ForeignKey("risks.risk_id"), primary_key=True)
    finding_id: Mapped[UUID] = mapped_column(ForeignKey("findings.finding_id"), primary_key=True)
    linked_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)


class IncidentRecord(Base):
    """The newest known state of a Blue incident."""
    __tablename__ = "incidents"
    incident_id: Mapped[UUID] = mapped_column(primary_key=True)
    asset_id: Mapped[UUID] = mapped_column(index=True)
    mitre_attack_id: Mapped[str] = mapped_column(String(20))
    containment_status: Mapped[str] = mapped_column(String(50))
    detected_at: Mapped[datetime] = mapped_column(UtcDateTime)
    received_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)
    data: Mapped[dict] = mapped_column(JSON)
    links: Mapped[list["RiskIncident"]] = relationship()

    @property
    def risk_ids(self) -> list[UUID]:
        return [link.risk_id for link in self.links]


class RiskIncident(Base):
    """Which incidents are evidence for which risk."""
    __tablename__ = "risk_incidents"
    risk_id: Mapped[UUID] = mapped_column(ForeignKey("risks.risk_id"), primary_key=True)
    incident_id: Mapped[UUID] = mapped_column(ForeignKey("incidents.incident_id"),
                                              primary_key=True)
    linked_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)


class BiaAssessment(Base):
    """Recovery times of an asset. History: one row per assessment, never changed."""
    __tablename__ = "bia_assessments"
    __table_args__ = (
        CheckConstraint("rto_minutes + wrt_minutes <= mtd_minutes", name="recovery_within_mtd"),
        CheckConstraint("mtd_minutes > 0 AND rto_minutes > 0 AND wrt_minutes >= 0 "
                        "AND rpo_minutes >= 0", name="valid_minutes"))
    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[UUID] = mapped_column(index=True)
    mtd_minutes: Mapped[int]
    rto_minutes: Mapped[int]
    wrt_minutes: Mapped[int]
    rpo_minutes: Mapped[int]
    rationale: Mapped[str] = mapped_column(Text)
    role: Mapped[str] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)

    @property
    def timeline(self) -> Timeline:
        return check(RecoveryTimes(mtd_minutes=self.mtd_minutes, rto_minutes=self.rto_minutes,
                                   wrt_minutes=self.wrt_minutes, rpo_minutes=self.rpo_minutes))


def _newest(column):
    """Read-only: the value from the newest assessment, or None if never assessed."""
    return column_property(
        select(column).where(RiskAssessment.risk_id == Risk.risk_id)
        .order_by(RiskAssessment.id.desc()).limit(1).correlate_except(RiskAssessment)
        .scalar_subquery())


Risk.inherent_level = _newest(RiskAssessment.inherent_level)
Risk.residual_level = _newest(RiskAssessment.residual_level)


@event.listens_for(AuditLog, "before_update")
@event.listens_for(AuditLog, "before_delete")
@event.listens_for(RiskAssessment, "before_update")
@event.listens_for(RiskAssessment, "before_delete")
@event.listens_for(BiaAssessment, "before_update")
@event.listens_for(BiaAssessment, "before_delete")
def _append_only(mapper, connection, target):
    raise RuntimeError(f"{target.__tablename__} rows cannot be changed or deleted")
