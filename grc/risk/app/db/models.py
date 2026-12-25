"""Database tables. Each later module adds its own tables and migration."""
from datetime import date, datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import (JSON, CheckConstraint, DateTime, ForeignKey, MetaData, String, Text,
                        TypeDecorator, UniqueConstraint, event, select)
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
    patch_checks: Mapped[list["PatchCheck"]] = relationship(
        order_by="(PatchCheck.checked_at, PatchCheck.id)")

    @property
    def risk_ids(self) -> list[UUID]:
        return [link.risk_id for link in self.links]

    @property
    def patch_status(self) -> str | None:
        """The result of the latest check, or None if no patch was checked."""
        return self.patch_checks[-1].result if self.patch_checks else None


class PatchCheck(Base):
    """One retest of a finding after a patch. History: never changed."""
    __tablename__ = "patch_checks"
    __table_args__ = (CheckConstraint("result IN ('verified', 'failed')", name="result"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[UUID] = mapped_column(ForeignKey("findings.finding_id"), index=True)
    result: Mapped[str] = mapped_column(String(50))
    checked_at: Mapped[datetime] = mapped_column(UtcDateTime)
    evidence: Mapped[str] = mapped_column(Text)
    role: Mapped[str] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)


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


class ComplianceExportRecord(Base):
    """One copy of the compliance part's file. History: never changed, the newest counts."""
    __tablename__ = "compliance_exports"
    export_id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    source: Mapped[str] = mapped_column(String(50))  # "service" or "file"
    generated_at: Mapped[datetime] = mapped_column(UtcDateTime)  # says the other part
    received_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)
    data: Mapped[dict] = mapped_column(JSON)
    role: Mapped[str] = mapped_column(String(50))


class RiskControl(Base):
    """A person linked a control of the compliance part to a risk."""
    __tablename__ = "risk_controls"
    risk_id: Mapped[UUID] = mapped_column(ForeignKey("risks.risk_id"), primary_key=True)
    control_id: Mapped[str] = mapped_column(String(30), primary_key=True)
    role: Mapped[str] = mapped_column(String(50))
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


class Treatment(Base):
    """What is done about a risk. An acceptance has no status here: its state is the
    state of its approval, so the two can never disagree."""
    __tablename__ = "treatments"
    __table_args__ = (CheckConstraint(
        "(strategy = 'accept' AND status IS NULL) OR "
        "(strategy IN ('mitigate', 'transfer', 'avoid') AND status IS NOT NULL AND "
        "status IN ('PLANNED', 'IN_PROGRESS', 'COMPLETED', 'CANCELLED'))",
        name="strategy_and_status"),)
    treatment_id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    risk_id: Mapped[UUID] = mapped_column(ForeignKey("risks.risk_id"), index=True)
    strategy: Mapped[str] = mapped_column(String(50))
    stored_plan: Mapped[dict] = mapped_column("plan", JSON)
    status: Mapped[str | None] = mapped_column(String(50))
    role: Mapped[str] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)
    approval: Mapped["Approval | None"] = relationship(back_populates="treatment")

    @property
    def state(self) -> str:
        return self.approval.status if self.approval else self.status

    @property
    def plan(self) -> dict:
        return self.approval.request if self.approval else self.stored_plan

    @property
    def approval_id(self) -> UUID | None:
        return self.approval.approval_id if self.approval else None


class Approval(Base):
    """A request that only a CISO can decide, once. The database enforces the lock too."""
    __tablename__ = "approvals"
    __table_args__ = (
        CheckConstraint("(kind = 'risk_acceptance' AND treatment_id IS NOT NULL) OR "
                        "(kind = 'policy_exception' AND treatment_id IS NULL)", name="kind"),
        CheckConstraint(
            "(status = 'PENDING_CISO_APPROVAL' AND approver_name IS NULL AND rationale IS NULL "
            "AND decided_role IS NULL AND decided_at IS NULL AND seal IS NULL) OR "
            "(status IN ('APPROVED', 'REJECTED') AND approver_name IS NOT NULL "
            "AND length(trim(approver_name)) > 0 AND rationale IS NOT NULL "
            "AND length(trim(rationale)) > 0 AND decided_role IS NOT NULL "
            "AND decided_role = 'ciso' AND decided_at IS NOT NULL AND seal IS NOT NULL "
            "AND length(seal) = 64)", name="ciso_lock"))
    approval_id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    kind: Mapped[str] = mapped_column(String(50))
    asset_id: Mapped[UUID]
    treatment_id: Mapped[UUID | None] = mapped_column(ForeignKey("treatments.treatment_id"),
                                                      unique=True)
    request: Mapped[dict] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(50))
    requested_role: Mapped[str] = mapped_column(String(50))
    requested_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)
    approver_name: Mapped[str | None] = mapped_column(String(200))
    rationale: Mapped[str | None] = mapped_column(Text)
    decided_role: Mapped[str | None] = mapped_column(String(50))
    decided_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    levels: Mapped[dict | None] = mapped_column(JSON(none_as_null=True))
    seal: Mapped[str | None] = mapped_column(String(64))
    treatment: Mapped[Treatment | None] = relationship(back_populates="approval")


class Safeguard(Base):
    """Something that could treat risks, with its cost and expected effect. Only
    `retired_at` ever changes, through services/optimizer.py."""
    __tablename__ = "safeguards"
    __table_args__ = (CheckConstraint(
        "strategy IN ('mitigate', 'transfer', 'avoid') AND cost >= 0", name="strategy_and_cost"),)
    safeguard_id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    method: Mapped[str] = mapped_column(String(50))
    strategy: Mapped[str] = mapped_column(String(50))
    name: Mapped[str] = mapped_column(String(200))
    cost: Mapped[int]
    effects: Mapped[list] = mapped_column(JSON)
    basis: Mapped[str] = mapped_column(Text)
    requires: Mapped[list] = mapped_column(JSON)
    excludes: Mapped[list] = mapped_column(JSON)
    role: Mapped[str] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)
    retired_at: Mapped[datetime | None] = mapped_column(UtcDateTime)


class Optimization(Base):
    """One optimizer run. History: never changed. A plan over the budget cannot be stored."""
    __tablename__ = "optimizations"
    __table_args__ = (CheckConstraint(
        "total_cost >= 0 AND total_cost <= budget AND total_reduction >= 0",
        name="within_budget"),)
    optimization_id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    method: Mapped[str] = mapped_column(String(50))
    budget: Mapped[int]
    total_cost: Mapped[int]
    total_reduction: Mapped[int]
    result: Mapped[dict] = mapped_column(JSON)
    role: Mapped[str] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)


class BusinessService(Base):
    """Something the business offers, and the systems behind it. Only `retired_at` changes."""
    __tablename__ = "business_services"
    __table_args__ = (CheckConstraint("criticality_tier BETWEEN 1 AND 4 AND mtd_minutes > 0",
                                      name="tier_and_mtd"),)
    service_id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(200))
    owner: Mapped[str] = mapped_column(String(200))
    criticality_tier: Mapped[int]
    mtd_minutes: Mapped[int]
    asset_ids: Mapped[list] = mapped_column(JSON)
    rationale: Mapped[str] = mapped_column(Text)
    role: Mapped[str] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)
    retired_at: Mapped[datetime | None] = mapped_column(UtcDateTime)


class RecoveryPlan(Base):
    """History: the newest plan of an asset counts. Its result is calculated at every view;
    `status_then` is what it was when it was saved."""
    __tablename__ = "recovery_plans"
    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[UUID] = mapped_column(index=True)
    plan: Mapped[dict] = mapped_column(JSON)
    status_then: Mapped[str] = mapped_column(String(50))
    role: Mapped[str] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)


class SiteReview(Base):
    """One comparison of alternate sites. History: never changed."""
    __tablename__ = "site_reviews"
    __table_args__ = (CheckConstraint("budget >= 0", name="budget"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[UUID] = mapped_column(index=True)
    budget: Mapped[int]
    times: Mapped[dict] = mapped_column(JSON)
    result: Mapped[dict] = mapped_column(JSON)
    role: Mapped[str] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)


class Vendor(Base):
    """Only `retired_at` changes."""
    __tablename__ = "vendors"
    vendor_id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(200))
    service: Mapped[str] = mapped_column(String(200))
    contact: Mapped[str] = mapped_column(String(200))
    asset_ids: Mapped[list] = mapped_column(JSON)
    role: Mapped[str] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)
    retired_at: Mapped[datetime | None] = mapped_column(UtcDateTime)


class VendorSla(Base):
    """History: the newest SLA of a vendor counts."""
    __tablename__ = "vendor_slas"
    id: Mapped[int] = mapped_column(primary_key=True)
    vendor_id: Mapped[UUID] = mapped_column(ForeignKey("vendors.vendor_id"), index=True)
    source_name: Mapped[str] = mapped_column(String(200))
    text: Mapped[str] = mapped_column(Text)
    terms: Mapped[dict] = mapped_column(JSON)
    role: Mapped[str] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)


class SlaMeasurement(Base):
    """Downtime of a vendor in one period, compared with the SLA of that moment."""
    __tablename__ = "sla_measurements"
    __table_args__ = (UniqueConstraint("vendor_id", "period_start", "period_end"),
                      CheckConstraint("downtime_minutes >= 0 AND period_end >= period_start",
                                      name="period"))
    id: Mapped[int] = mapped_column(primary_key=True)
    vendor_id: Mapped[UUID] = mapped_column(ForeignKey("vendors.vendor_id"))
    period_start: Mapped[date]
    period_end: Mapped[date]
    downtime_minutes: Mapped[int]
    result: Mapped[dict] = mapped_column(JSON)
    role: Mapped[str] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)


class BreachCase(Base):
    """A possible personal data breach. What happened to it is in BreachEvent."""
    __tablename__ = "breach_cases"
    case_id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    asset_id: Mapped[UUID] = mapped_column(index=True)
    incident_id: Mapped[UUID | None] = mapped_column(ForeignKey("incidents.incident_id"),
                                                     index=True)
    title: Mapped[str] = mapped_column(String(200))
    aware_at: Mapped[datetime] = mapped_column(UtcDateTime)
    role: Mapped[str] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)
    events: Mapped[list["BreachEvent"]] = relationship(order_by="BreachEvent.id")


class BreachEvent(Base):
    """History: assessed, notified or closed. Never changed. A duty is reported once."""
    __tablename__ = "breach_events"
    __table_args__ = (
        UniqueConstraint("case_id", "duty"),
        CheckConstraint("kind IN ('assessed', 'notified', 'closed') AND "
                        "((kind = 'notified') = (duty IS NOT NULL))", name="kind"))
    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[UUID] = mapped_column(ForeignKey("breach_cases.case_id"))
    kind: Mapped[str] = mapped_column(String(50))
    duty: Mapped[str | None] = mapped_column(String(100))  # "gdpr.authority"
    data: Mapped[dict] = mapped_column(JSON)
    role: Mapped[str] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)


class CsirtAssignment(Base):
    """Who fills a CSIRT role. History: the newest row of a role counts."""
    __tablename__ = "csirt_assignments"
    id: Mapped[int] = mapped_column(primary_key=True)
    csirt_role: Mapped[str] = mapped_column(String(50), index=True)
    person: Mapped[str] = mapped_column(String(200))
    contact: Mapped[str] = mapped_column(String(200))
    backup: Mapped[str] = mapped_column(String(200))
    role: Mapped[str] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)


class AfterActionReview(Base):
    """A snapshot. It can only be signed, once, by the CISO (services/aar.py)."""
    __tablename__ = "after_action_reviews"
    __table_args__ = (
        UniqueConstraint("incident_id", "version"),
        CheckConstraint(
            "(status = 'DRAFT' AND signer_name IS NULL AND sign_rationale IS NULL "
            "AND signed_role IS NULL AND signed_at IS NULL AND seal IS NULL) OR "
            "(status = 'SIGNED' AND signer_name IS NOT NULL AND length(trim(signer_name)) > 0 "
            "AND sign_rationale IS NOT NULL AND length(trim(sign_rationale)) > 0 "
            "AND signed_role IS NOT NULL AND signed_role = 'ciso' AND signed_at IS NOT NULL "
            "AND seal IS NOT NULL AND length(seal) = 64)", name="ciso_signature"))
    aar_id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    incident_id: Mapped[UUID] = mapped_column(ForeignKey("incidents.incident_id"))
    version: Mapped[int]
    content: Mapped[dict] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(50), default="DRAFT")
    role: Mapped[str] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utc_now)
    signer_name: Mapped[str | None] = mapped_column(String(200))
    sign_rationale: Mapped[str | None] = mapped_column(Text)
    signed_role: Mapped[str | None] = mapped_column(String(50))
    signed_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    seal: Mapped[str | None] = mapped_column(String(64))


def _newest(column):
    """Read-only: the value from the newest assessment, or None if never assessed."""
    return column_property(
        select(column).where(RiskAssessment.risk_id == Risk.risk_id)
        .order_by(RiskAssessment.id.desc()).limit(1).correlate_except(RiskAssessment)
        .scalar_subquery())


Risk.method = _newest(RiskAssessment.method)
Risk.inherent_level = _newest(RiskAssessment.inherent_level)
Risk.residual_level = _newest(RiskAssessment.residual_level)


@event.listens_for(AuditLog, "before_update")
@event.listens_for(AuditLog, "before_delete")
@event.listens_for(RiskAssessment, "before_update")
@event.listens_for(RiskAssessment, "before_delete")
@event.listens_for(BiaAssessment, "before_update")
@event.listens_for(BiaAssessment, "before_delete")
@event.listens_for(PatchCheck, "before_update")
@event.listens_for(PatchCheck, "before_delete")
@event.listens_for(Safeguard, "before_update")
@event.listens_for(Safeguard, "before_delete")
@event.listens_for(Optimization, "before_update")
@event.listens_for(Optimization, "before_delete")
@event.listens_for(Approval, "before_update")  # services/approvals.py has the only way
@event.listens_for(Approval, "before_delete")
def _append_only(mapper, connection, target):
    raise RuntimeError(f"{target.__tablename__} rows cannot be changed or deleted")


# The services retire, or sign, with one explicit SQL statement; nothing else may change a row.
for _table in (BusinessService, RecoveryPlan, SiteReview, Vendor, VendorSla, SlaMeasurement,
               BreachCase, BreachEvent, CsirtAssignment, AfterActionReview, ComplianceExportRecord):
    event.listen(_table, "before_update", _append_only)
    event.listen(_table, "before_delete", _append_only)
