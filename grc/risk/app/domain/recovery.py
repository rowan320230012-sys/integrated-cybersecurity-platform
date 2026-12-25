"""Recovery plans, alternate sites and service criticality (M12-01, M12-02). Calculation only.

The hard rule is the SRS rule RTO + WRT <= MTD. RPO is compared with data loss only.
"""
from collections.abc import Iterable, Mapping
from datetime import date
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from grc.risk.app.domain.bia import MoreThanZero, RecoveryTimes, ZeroOrMore
from grc.risk.app.domain.methodologies.common import load
from grc.risk.app.schemas.text import Name

RULES = load("recovery")
SiteType = Literal["cold", "warm", "hot", "mirrored", "shared"]
Document = Literal["contacts", "vendor_contacts", "bia", "recovery_procedures", "test_procedures",
                   "equipment_list", "alternate_procedures", "interconnections", "vendor_slas"]


class Step(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Name
    phase: Literal["restore", "resume"]  # restore counts for RTO, resume (checking) for WRT
    minutes: MoreThanZero
    responsible: Name


class PlanTest(BaseModel):
    """The last time the plan was tried, with measured times."""
    model_config = ConfigDict(extra="forbid")
    tested_on: date
    passed: Annotated[bool, Field(strict=True)]
    restore_minutes: MoreThanZero
    resume_minutes: ZeroOrMore


class Plan(BaseModel):
    model_config = ConfigDict(extra="forbid")
    owner: Name
    steps: Annotated[list[Step], Field(min_length=1, max_length=50)]  # done one after another
    backup_interval_minutes: ZeroOrMore  # 0: copied all the time
    documents: Annotated[list[Document], Field(max_length=9)] = []
    last_test: PlanTest | None = None


class Check(BaseModel):
    id: str
    kind: Literal["rule", "advice"]  # a failed rule makes the plan invalid
    passed: bool
    text: str


class PlanResult(BaseModel):
    status: Literal["VALID", "VALID_WITH_GAPS", "INVALID"]
    restore_minutes: int
    resume_minutes: int
    checks: list[Check]


def check_plan(plan: Plan, times: RecoveryTimes, slower_dependencies: Mapping[str, int],
               today: date) -> PlanResult:
    """`slower_dependencies`: systems this one needs whose RTO is longer, by name."""
    restore = sum(step.minutes for step in plan.steps if step.phase == "restore")
    resume = sum(step.minutes for step in plan.steps if step.phase == "resume")
    checks = [
        _limit("has_restore_step", restore > 0, "The plan has a step that restores the system"
               if restore else "The plan has no step that restores the system"),
        _limit("restore_within_rto", restore <= times.rto_minutes,
               f"Restore steps {restore} min, RTO {times.rto_minutes} min"),
        _limit("resume_within_wrt", resume <= times.wrt_minutes,
               f"Resume steps {resume} min, WRT {times.wrt_minutes} min"),
        _limit("total_within_mtd", restore + resume <= times.mtd_minutes,
               f"Total {restore} + {resume} = {restore + resume} min, "
               f"MTD {times.mtd_minutes} min"),
        _limit("backup_within_rpo", plan.backup_interval_minutes <= times.rpo_minutes,
               f"A backup every {plan.backup_interval_minutes} min can lose that much data, "
               f"RPO {times.rpo_minutes} min")]
    test = plan.last_test
    if test:
        total = test.restore_minutes + test.resume_minutes
        checks.append(_limit("tested_within_mtd", total <= times.mtd_minutes,
                             f"Measured in the last test: {total} min, "
                             f"MTD {times.mtd_minutes} min"))
    age = (today - test.tested_on).days if test else None
    limit = RULES["test_interval_days"]
    checks.append(Check(id="tested", kind="advice",
                        passed=bool(test and test.passed and age <= limit),
                        text="Never tested" if not test else "The last test failed"
                        if not test.passed else f"Last test {age} days ago, limit {limit}"))
    missing = [text for name, text in RULES["documents"].items() if name not in plan.documents]
    checks.append(Check(id="documents", kind="advice", passed=not missing, text=(
        f"Missing: {'; '.join(missing)}" if missing else "All documents of NIST's list are there")))
    checks.append(Check(id="dependencies", kind="advice", passed=not slower_dependencies, text=(
        f"RTO is {times.rto_minutes} min, but it needs slower systems: " + ", ".join(
            f"{name} ({rto} min)" for name, rto in slower_dependencies.items())
        if slower_dependencies else "Every system it needs has the same or a shorter RTO")))
    status = ("INVALID" if any(not c.passed for c in checks if c.kind == "rule") else
              "VALID" if all(c.passed for c in checks) else "VALID_WITH_GAPS")
    return PlanResult(status=status, restore_minutes=restore, resume_minutes=resume,
                      checks=checks)


def _limit(name: str, passed: bool, text: str) -> Check:
    return Check(id=name, kind="rule", passed=passed, text=text)


class SiteOption(BaseModel):
    """An offer or a measured fact, typed by a person. No minutes or prices are built in."""
    model_config = ConfigDict(extra="forbid")
    site_type: SiteType
    provider: Name
    ready_minutes: ZeroOrMore  # from the disaster until the system runs there
    data_loss_minutes: ZeroOrMore
    yearly_cost: Annotated[int, Field(strict=True, ge=0, le=1_000_000_000)]  # synthetic


class SiteVerdict(BaseModel):
    option: SiteOption
    feasible: bool
    chosen: bool
    reasons: list[str]


class SiteAdvice(BaseModel):
    recommended: SiteType | None
    text: str
    options: list[SiteVerdict]


def recommend_site(times: RecoveryTimes, budget: int, options: list[SiteOption]) -> SiteAdvice:
    """The cheapest option that meets MTD, RPO and the budget. Ties: the faster one."""
    found = []
    for option in options:
        total = option.ready_minutes + times.wrt_minutes
        problems = []
        if total > times.mtd_minutes:
            problems.append(f"Too slow: {option.ready_minutes} + WRT {times.wrt_minutes} = "
                            f"{total} min, MTD {times.mtd_minutes} min")
        if option.data_loss_minutes > times.rpo_minutes:
            problems.append(f"Loses too much data: {option.data_loss_minutes} min, "
                            f"RPO {times.rpo_minutes} min")
        if option.yearly_cost > budget:
            problems.append(f"Over budget: {option.yearly_cost}, budget {budget}")
        found.append((option, problems, total))
    order = {id(option): (option.yearly_cost, option.ready_minutes, option.data_loss_minutes,
                          option.site_type, option.provider) for option in options}
    good = [option for option, problems, _ in found if not problems]
    best = min(good, key=lambda option: order[id(option)], default=None)
    verdicts = []
    for option, problems, total in found:
        reasons = list(problems)
        if option is best:
            reasons = [f"Cheapest option that fits: {total} of {times.mtd_minutes} min, "
                       f"cost {option.yearly_cost} of {budget}"]
        elif not problems:
            reasons = [f"It fits, but {best.site_type} from {best.provider} is "
                       + ("cheaper" if best.yearly_cost < option.yearly_cost else
                          "as cheap and not slower")]
        if not problems and option.ready_minutes > times.rto_minutes:
            reasons.append(f"Ready after {option.ready_minutes} min, later than the RTO of "
                           f"{times.rto_minutes} min. Correct the BIA before using it")
        if option.site_type == "shared":
            reasons.append("Shared: it may be full when a disaster hits several members, so agree "
                           "on priority")
        verdicts.append(SiteVerdict(option=option, feasible=not problems, chosen=option is best,
                                    reasons=reasons))
    if best:
        text = f"{best.site_type.capitalize()} site from {best.provider}"
    else:
        in_time = [option.yearly_cost for option, _, total in found if total <= times.mtd_minutes
                   and option.data_loss_minutes <= times.rpo_minutes]
        text = "No feasible site. " + (
            f"The cheapest one that is fast enough costs {min(in_time)}" if in_time
            else "None of the options is fast enough and keeps enough data")
    return SiteAdvice(recommended=best and best.site_type, text=text, options=verdicts)


def needed_by(targets: Iterable[UUID], dependencies: Mapping[UUID, Iterable[UUID]]) -> set[UUID]:
    """Everything the targets need, directly or through others. A circle does no harm."""
    todo, seen = list(targets), set()
    while todo:
        for other in dependencies[todo.pop()]:
            if other not in seen:
                seen.add(other)
                todo.append(other)
    return seen
