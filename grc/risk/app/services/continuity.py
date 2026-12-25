"""Business services, recovery plans and alternate sites (M12-01, M12-02)."""
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from grc.risk.app.db.models import BusinessService, RecoveryPlan, SiteReview, utc_now
from grc.risk.app.domain import recovery
from grc.risk.app.domain.bia import RecoveryTimes
from grc.risk.app.ingestion.fixtures import load_assets
from grc.risk.app.schemas.resilience import (AssetCriticality, PlanCreate, PlanRead, ServiceAsset,
                                             ServiceCreate, ServiceRead, SiteRead, SiteRequest)
from grc.risk.app.services import bia, history
from shared.services.errors import ApiError


def _dependencies() -> dict[UUID, list[UUID]]:
    return {asset.asset_id: asset.dependencies for asset in load_assets().values()}


def times_now(session: Session) -> dict[UUID, RecoveryTimes]:
    return {row.asset_id: row.times for row in bia.current(session)}


def check_assets(asset_ids: list[UUID]) -> list[str]:
    for asset_id in asset_ids:
        bia.get_asset(asset_id)
    if len(set(asset_ids)) != len(asset_ids):
        raise ApiError(422, "SAME_ASSET_TWICE", "Name each asset only once")
    return [str(asset_id) for asset_id in asset_ids]


# --- Business services and criticality ---

def create_service(session: Session, data: ServiceCreate, role: str, request_id: str):
    values = {**data.model_dump(), "asset_ids": check_assets(data.asset_ids)}
    return history.save(session, BusinessService(**values, role=role), "service.create",
                        lambda row: row.service_id, role, request_id)


def retire_service(session: Session, service_id: UUID, role: str, request_id: str):
    return history.retire(session, BusinessService, BusinessService.service_id, service_id,
                          "service.retire", role, request_id)


def list_services(session: Session) -> list[ServiceRead]:
    times = times_now(session)
    return [view_service(session, row, times) for row in session.scalars(
        select(BusinessService).where(BusinessService.retired_at.is_(None))
        .order_by(BusinessService.criticality_tier, BusinessService.name,
                  BusinessService.service_id))]


def view_service(session: Session, row: BusinessService, times=None) -> ServiceRead:
    """Every system behind the service must be back within the service's MTD."""
    times = times or times_now(session)
    direct = {UUID(asset_id) for asset_id in row.asset_ids}
    assets = []
    for asset in load_assets().values():
        if asset.asset_id not in direct | recovery.needed_by(direct, _dependencies()):
            continue
        its = times[asset.asset_id]
        total, problems = its.rto_minutes + its.wrt_minutes, []
        if total > row.mtd_minutes:
            problems.append(f"RTO + WRT = {total} min, MTD of the service {row.mtd_minutes} min")
        if asset.criticality_tier > row.criticality_tier:
            problems.append(f"Tier {asset.criticality_tier} in the registry, but the service is "
                            f"tier {row.criticality_tier}")
        assets.append(ServiceAsset(asset_id=asset.asset_id, hostname=asset.hostname,
                                   direct=asset.asset_id in direct, recovery_minutes=total,
                                   asset_tier=asset.criticality_tier, problems=problems))
    return ServiceRead(
        **{name: getattr(row, name) for name in ("service_id", "name", "owner", "rationale",
                                                 "criticality_tier", "mtd_minutes", "role",
                                                 "created_at")},
        assets=assets, retired=row.retired_at is not None,
        status="GAPS" if any(asset.problems for asset in assets) else "OK")


def criticality(session: Session) -> list[AssetCriticality]:
    """A system is at least as critical as the most critical thing that needs it (Q20)."""
    assets, dependencies = load_assets(), _dependencies()
    users: dict[UUID, list[tuple[int, str]]] = {asset_id: [] for asset_id in assets}
    for asset in assets.values():
        for other in recovery.needed_by([asset.asset_id], dependencies):
            users[other].append((asset.criticality_tier, asset.hostname))
    for service in session.scalars(select(BusinessService).where(
            BusinessService.retired_at.is_(None))):
        direct = {UUID(asset_id) for asset_id in service.asset_ids}
        for other in direct | recovery.needed_by(direct, dependencies):
            users[other].append((service.criticality_tier, f"{service.name} (service)"))
    result = []
    for asset in assets.values():
        tier = min([asset.criticality_tier, *(tier for tier, _ in users[asset.asset_id])])
        result.append(AssetCriticality(
            asset_id=asset.asset_id, hostname=asset.hostname, effective_tier=tier,
            registry_tier=asset.criticality_tier, raised_by=sorted(
                name for its, name in users[asset.asset_id] if its == tier)
            if tier < asset.criticality_tier else []))
    return sorted(result, key=lambda row: (row.effective_tier, row.hostname))


# --- Recovery plans ---

def create_plan(session: Session, data: PlanCreate, role: str, request_id: str) -> RecoveryPlan:
    """An invalid plan is saved too, marked INVALID, so the problem stays visible."""
    bia.get_asset(data.asset_id)
    plan = recovery.Plan(**data.model_dump(exclude={"asset_id"}))
    if plan.last_test and plan.last_test.tested_on > utc_now().date():
        raise ApiError(422, "DATE_IN_THE_FUTURE", "The last test cannot be in the future")
    status = _check(session, data.asset_id, plan).status
    row = RecoveryPlan(asset_id=data.asset_id, plan=plan.model_dump(mode="json"),
                       status_then=status, role=role)
    return history.save(session, row, f"plan.{status.lower()}", lambda r: r.asset_id, role,
                        request_id)


def view_plan(session: Session, row: RecoveryPlan) -> PlanRead:
    plan = recovery.Plan.model_validate(row.plan)
    return PlanRead(id=row.id, asset_id=row.asset_id, plan=plan, status_then=row.status_then,
                    role=row.role, created_at=row.created_at,
                    result=_check(session, row.asset_id, plan))


def list_plans(session: Session) -> list[PlanRead]:
    """The newest plan of every asset that has one."""
    newest = select(func.max(RecoveryPlan.id)).group_by(RecoveryPlan.asset_id)
    return [view_plan(session, row) for row in session.scalars(
        select(RecoveryPlan).where(RecoveryPlan.id.in_(newest)).order_by(RecoveryPlan.id))]


def plan_history(session: Session, asset_id: UUID, limit: int, offset: int) -> list[PlanRead]:
    bia.get_asset(asset_id)
    return [view_plan(session, row) for row in session.scalars(
        select(RecoveryPlan).where(RecoveryPlan.asset_id == asset_id)
        .order_by(RecoveryPlan.id.desc()).limit(limit).offset(offset))]


def _check(session: Session, asset_id: UUID, plan: recovery.Plan) -> recovery.PlanResult:
    times, assets = times_now(session), load_assets()
    slower = {assets[other].hostname: times[other].rto_minutes
              for other in recovery.needed_by([asset_id], _dependencies())
              if times[other].rto_minutes > times[asset_id].rto_minutes}
    return recovery.check_plan(plan, times[asset_id], dict(sorted(slower.items())),
                               utc_now().date())


# --- Alternate sites ---

def review_sites(session: Session, data: SiteRequest, role: str, request_id: str) -> SiteRead:
    bia.get_asset(data.asset_id)
    times = times_now(session)[data.asset_id]
    result = recovery.recommend_site(times, data.budget, data.options)
    row = SiteReview(asset_id=data.asset_id, budget=data.budget, times=times.model_dump(),
                     result=result.model_dump(mode="json"), role=role)
    return SiteRead.model_validate(history.save(
        session, row, "site.recommend", lambda r: r.asset_id, role, request_id))


def list_site_reviews(session: Session, asset_id: UUID | None, limit: int, offset: int):
    rows = select(SiteReview).order_by(SiteReview.id.desc()).limit(limit).offset(offset)
    if asset_id:
        rows = rows.where(SiteReview.asset_id == asset_id)
    return session.scalars(rows).all()
