"""What needs a decision now, and where the risks stand. Only counts: no new score is made."""
from collections import Counter

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from grc.risk.app.db.models import (Approval, FindingRecord, IncidentRecord, Risk, Treatment,
                                    utc_now)
from grc.risk.app.domain.methodologies import METHODS, level_order
from grc.risk.app.schemas.dashboard import DashboardRead, LevelCount, MethodCount, ToDo
from grc.risk.app.schemas.treatment import PENDING
from grc.risk.app.services import aar, approvals, bia, breaches, compliance, continuity, vendors

MANY = 1_000_000  # read all rows; this is a small register
LATE = ("OVERDUE", "IMMEDIATE")


def read(session: Session) -> DashboardRead:
    risks = session.execute(select(Risk.risk_id, Risk.method, Risk.inherent_level,
                                   Risk.residual_level)).all()
    return DashboardRead(
        risks=len(risks), not_assessed=sum(r.method is None for r in risks),
        methods=[_method(name, [r for r in risks if r.method == name]) for name in METHODS
                 if any(r.method == name for r in risks)],
        to_do=_to_do(session), response=aar.mean_times(session))


def _method(name: str, risks) -> MethodCount:
    """Levels of different methods cannot be compared, so each method has its own counts."""
    inherent, residual = (Counter(getattr(r, f"{kind}_level") for r in risks)
                          for kind in ("inherent", "residual"))
    return MethodCount(method=name, name=METHODS[name].CONFIG["name"], risks=len(risks),
                       residual_not_calculated=residual[None],
                       levels=[LevelCount(level=level, inherent=inherent[level],
                                          residual=residual[level])
                               for level in reversed(level_order(name))])


def _to_do(session: Session) -> list[ToDo]:
    today = utc_now().date().isoformat()

    def unlinked(table) -> int:
        return session.scalar(select(func.count()).select_from(table).where(~table.links.any()))

    signed = [approvals.view(session, row) for row in
              session.scalars(select(Approval).where(Approval.status == "APPROVED"))]
    waiting = session.scalar(select(func.count()).select_from(Approval)
                             .where(Approval.status == PENDING))
    late_plans = sum(row.stored_plan.get("due_date", "9999") < today for row in session.scalars(
        select(Treatment).where(Treatment.status.in_(("PLANNED", "IN_PROGRESS")))))
    clocks = Counter(clock.status for case in breaches.list_cases(session, MANY, 0)
                     if case.status == "OPEN" for clock in case.clocks)
    services = sum(s.status == "GAPS" for s in continuity.list_services(session))
    plans = {plan.asset_id: plan.result.status for plan in continuity.list_plans(session)}
    no_plan = sum(plans.get(row.asset_id) in (None, "INVALID") for row in bia.current(session))
    suppliers = sum(v.status != "OK" and not v.retired for v in vendors.list_vendors(session))
    now = compliance.current(session)
    weak = sum(c.state != "implemented" and not c.risk_ids for c in now.controls) if now else 0
    rows = [
        ("breach_late", "Breach notices late or due immediately",
         sum(clocks[s] for s in LATE), "/ui/breaches", True),
        ("seal_broken", "Signed decisions whose seal does not match",
         sum(a.seal_status == "broken" for a in signed), "/ui/approvals", True),
        ("breach_soon", "Breach notices close to their deadline",
         clocks["WARNING"], "/ui/breaches", False),
        ("approval", "Requests waiting for the CISO", waiting, "/ui/approvals", False),
        ("decision_old", "Signed decisions that expired or whose risk level changed",
         sum(a.seal_status != "broken" and (not a.in_force or a.level_changed) for a in signed),
         "/ui/approvals", False),
        ("treatment_late", "Treatments past their due date", late_plans, "/ui/risks", False),
        ("finding", "Findings not linked to a risk", unlinked(FindingRecord), "/ui/findings", False),
        ("incident", "Incidents not linked to a risk", unlinked(IncidentRecord),
         "/ui/incidents", False),
        ("control", "Weak compliance controls that no risk covers", weak, "/ui/compliance", False),
        ("service", "Business services whose systems recover too late", services,
         "/ui/continuity", False),
        ("plan", "Systems without a valid recovery plan", no_plan, "/ui/continuity", False),
        ("vendor", "Vendors without an SLA or with gaps in it", suppliers, "/ui/vendors", False)]
    return [ToDo(id=i, text=text, count=count, page=page, urgent=urgent)
            for i, text, count, page, urgent in rows]
