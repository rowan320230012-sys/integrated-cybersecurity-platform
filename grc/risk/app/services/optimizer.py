"""Safeguards, their estimated effect, and optimizer runs (M11-02).

A run is advice. It changes no risk level and starts no treatment: a person does that.
"""
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from grc.risk.app.db.models import AuditLog, Optimization, Risk, Safeguard, utc_now
from grc.risk.app.domain import optimizer as solver
from grc.risk.app.domain import treatment_effect
from grc.risk.app.domain.methodologies import METHODS, level_order
from grc.risk.app.schemas.optimizer import (EffectRead, OptimizeRequest, SafeguardCreate,
                                            SafeguardRead)
from grc.risk.app.services import assessments
from shared.services.errors import ApiError

MAX_RISKS = 50


def create(session: Session, data: SafeguardCreate, role: str, request_id: str) -> Safeguard:
    risk_ids = [effect.risk_id for effect in data.effects]
    if len(set(risk_ids)) != len(risk_ids):
        raise ApiError(422, "SAME_RISK_TWICE", "Name each risk only once")
    active = _active(session, data.method)
    if len(active) >= solver.MAX_SAFEGUARDS:
        raise ApiError(409, "TOO_MANY_SAFEGUARDS",
                       f"At most {solver.MAX_SAFEGUARDS} active safeguards per method")
    for effect in data.effects:
        case = _case(session, effect.risk_id, data.method)
        if case is None:
            raise ApiError(422, "NOT_ASSESSED_WITH_METHOD",
                           f"Risk {effect.risk_id} is unknown or not assessed with {data.method}")
        try:
            treatment_effect.check(data.method, case[0], effect.changes)
        except ValueError as error:
            raise ApiError(422, "INVALID_EFFECT", _first_line(error)) from None
        if sum(_acts_on(row, effect.risk_id) for row in active) >= solver.MAX_PER_RISK:
            raise ApiError(409, "TOO_MANY_SAFEGUARDS",
                           f"At most {solver.MAX_PER_RISK} active safeguards per risk")
    known = {row.safeguard_id for row in active}
    for other in {*data.requires, *data.excludes}:
        if other not in known:
            raise ApiError(422, "UNKNOWN_SAFEGUARD",
                           f"{other} is not an active safeguard of this method")
    if set(data.requires) & set(data.excludes):
        raise ApiError(422, "CONTRADICTION", "A safeguard cannot require and exclude the same one")
    row = Safeguard(role=role, **data.model_dump(mode="json", exclude={"requires", "excludes"}),
                    requires=sorted({str(one) for one in data.requires}),
                    excludes=sorted({str(one) for one in data.excludes}))
    session.add(row)
    session.flush()
    session.add(AuditLog(role=role, action="safeguard.create", entity_id=row.safeguard_id,
                         request_id=request_id))
    session.commit()
    return row


def retire(session: Session, safeguard_id: UUID, role: str, request_id: str) -> Safeguard:
    """Safeguards are never edited or deleted, so old runs stay explainable."""
    row = session.get(Safeguard, safeguard_id)
    if row is None:
        raise ApiError(404, "NOT_FOUND", "Unknown safeguard_id")
    done = session.execute(update(Safeguard).values(retired_at=utc_now()).where(
        Safeguard.safeguard_id == safeguard_id, Safeguard.retired_at.is_(None))
        .execution_options(synchronize_session=False))
    if done.rowcount != 1:
        session.rollback()
        raise ApiError(409, "ALREADY_RETIRED", "This safeguard is already retired")
    session.add(AuditLog(role=role, action="safeguard.retire", entity_id=safeguard_id,
                         request_id=request_id))
    session.commit()
    session.refresh(row)
    return row


def list_safeguards(session: Session, include_retired: bool = False) -> list[SafeguardRead]:
    rows = select(Safeguard).order_by(Safeguard.created_at, Safeguard.safeguard_id)
    if not include_retired:
        rows = rows.where(Safeguard.retired_at.is_(None))
    cases: dict = {}
    return [view(session, row, cases) for row in session.scalars(rows)]


def view(session: Session, row: Safeguard, cases: dict | None = None) -> SafeguardRead:
    """The safeguard with its estimated effect on today's residual levels."""
    cases, order = {} if cases is None else cases, level_order(row.method)
    effects, reduction = [], 0
    for effect in row.effects:
        key = UUID(effect["risk_id"]), row.method
        if key not in cases:
            cases[key] = _case(session, *key)
        before = after = None
        if _fits(row.method, cases[key], effect["changes"]):
            before = treatment_effect.residual_level(row.method, *cases[key])
            after = treatment_effect.residual_level(row.method, *cases[key], [effect["changes"]])
            reduction += _drop(order, before, after)
        effects.append(EffectRead(risk_title=session.get(Risk, key[0]).title, before=before,
                                  after=after, **effect))
    return SafeguardRead(effects=effects, reduction=reduction,
                         retired=row.retired_at is not None, **{
                             name: getattr(row, name) for name in SafeguardRead.model_fields
                             if name not in ("effects", "reduction", "retired")})


def risks_of(session: Session, method: str) -> list[Risk]:
    return session.scalars(select(Risk).where(Risk.method == method).order_by(
        Risk.created_at, Risk.risk_id).limit(MAX_RISKS + 1)).all()


def run(session: Session, data: OptimizeRequest, role: str, request_id: str) -> Optimization:
    risks = risks_of(session, data.method)
    if not risks:
        raise ApiError(409, "NO_RISKS", "No risk is assessed with this method now")
    if len(risks) > MAX_RISKS:
        raise ApiError(409, "TOO_MANY_RISKS", f"At most {MAX_RISKS} risks per run")
    rows, order = _active(session, data.method), level_order(data.method)
    levels, packages, counted = {}, {}, set()
    for risk in risks:
        case = _case(session, risk.risk_id, data.method)
        changes = {str(row.safeguard_id): effect["changes"] for row in rows
                   for effect in row.effects if effect["risk_id"] == str(risk.risk_id)
                   and _fits(data.method, case, effect["changes"])}
        counted |= {(one, str(risk.risk_id)) for one in changes}
        levels[risk.risk_id] = {some: treatment_effect.residual_level(
            data.method, *case, [changes[one] for one in some])
            for some in solver.all_packages(list(changes))}
        before = levels[risk.risk_id][frozenset()]
        packages[str(risk.risk_id)] = {some: _drop(order, before, after)
                                       for some, after in levels[risk.risk_id].items()}
    problem = solver.Problem([solver.Safeguard(
        str(row.safeguard_id), row.name, row.cost, frozenset(row.requires),
        frozenset(row.excludes)) for row in rows], packages)
    try:
        plan = problem.best(data.budget)
        reasons = solver.explain(problem, plan, data.budget)
        following = problem.best(None, at_least=plan.reduction + 1, fewest=False)
    except solver.Unsolved as error:
        raise ApiError(503, "NOT_SOLVED", str(error)) from None
    result = {
        "solver": solver.SOLVER,
        "rules": treatment_effect.RULES["status"],
        "remaining_budget": data.budget - plan.cost,
        "next_step": following and {"budget": following.cost, "reduction": following.reduction},
        "safeguards": [{
            "safeguard_id": str(row.safeguard_id), "name": row.name, "strategy": row.strategy,
            "cost": row.cost, "chosen": str(row.safeguard_id) in plan.chosen,
            "reason": _reason(row, counted, reasons), "effects": row.effects,
            "requires": row.requires, "excludes": row.excludes} for row in rows],
        "risks": [_advice(risk, levels[risk.risk_id], plan.chosen, rows) for risk in risks]}
    row = Optimization(method=data.method, budget=data.budget, total_cost=plan.cost,
                       total_reduction=plan.reduction, result=result, role=role)
    session.add(row)
    session.flush()
    session.add(AuditLog(role=role, action="treatment.optimize", entity_id=row.optimization_id,
                         request_id=request_id))
    session.commit()
    return row


def get_run(session: Session, optimization_id: UUID) -> Optimization:
    row = session.get(Optimization, optimization_id)
    if row is None:
        raise ApiError(404, "NOT_FOUND", "Unknown optimization_id")
    return row


def check_current(session: Session, row: Optimization) -> None:
    """Refuse a plan that today's risks or safeguards no longer support."""
    active = {str(one.safeguard_id) for one in _active(session, row.method)}
    changes = {(s["safeguard_id"], effect["risk_id"]): effect["changes"]
               for s in row.result["safeguards"] for effect in s["effects"]}
    for risk in row.result["risks"]:
        case = _case(session, UUID(risk["risk_id"]), row.method)
        mine = [changes[one, risk["risk_id"]] for one in risk["chosen"]]
        if risk["chosen"] and not (
                active.issuperset(risk["chosen"]) and all(_fits(row.method, case, c) for c in mine)
                and treatment_effect.residual_level(row.method, *case) == risk["before"]
                and treatment_effect.residual_level(row.method, *case, mine) == risk["after"]):
            raise ApiError(409, "OUTDATED", f"\"{risk['title']}\" or a safeguard changed after this "
                                            "plan was made. Run the optimizer again")


def list_runs(session: Session, limit: int, offset: int):
    """Newest first."""
    return session.scalars(select(Optimization).order_by(
        Optimization.created_at.desc(), Optimization.optimization_id)
        .limit(limit).offset(offset)).all()


def _advice(risk: Risk, levels: dict, chosen: frozenset, rows: list[Safeguard]) -> dict:
    mine = max(levels, key=len)
    before, after = levels[frozenset()], levels[chosen & mine]
    used = [row for row in rows if str(row.safeguard_id) in chosen & mine]
    if used and after != before:
        strategies = sorted({row.strategy for row in used})
        text = f"{' and '.join(strategies).capitalize()}: {', '.join(row.name for row in used)}."
    else:
        strategies = []
        text = ("No safeguard is entered for this risk. " if not mine else
                "No safeguard for this risk is in the best plan. ") + (
                "Add one, or ask the CISO to accept the risk." if not mine else
                "Raise the budget, add a cheaper one, or ask the CISO to accept the risk.")
    return {"risk_id": str(risk.risk_id), "title": risk.title, "before": before, "after": after,
            "strategies": strategies, "recommendation": text,
            "chosen": [str(row.safeguard_id) for row in used]}


def _reason(row: Safeguard, counted: set, reasons: dict[str, str]) -> str:
    old = sum((str(row.safeguard_id), effect["risk_id"]) not in counted for effect in row.effects)
    return reasons[str(row.safeguard_id)] + (
        f" {old} of its estimates no longer fit the risk's assessment and are not counted."
        if old else "")


def _fits(method: str, case, changes: dict) -> bool:
    """False if the risk was assessed again and this estimate is not possible any more."""
    try:
        return bool(case) and treatment_effect.check(method, case[0], changes) is None
    except ValueError:
        return False


def _case(session: Session, risk_id: UUID, method: str):
    """What a person chose for this risk, and today's evidence. None: not this method now."""
    last = assessments.latest(session, risk_id)
    if last is None or last.method != method:
        return None
    return (METHODS[method].Inputs.model_validate(last.inputs),
            assessments.evidence(session, risk_id))


def _active(session: Session, method: str) -> list[Safeguard]:
    return session.scalars(select(Safeguard).where(
        Safeguard.method == method, Safeguard.retired_at.is_(None))
        .order_by(Safeguard.created_at, Safeguard.safeguard_id)).all()


def _acts_on(row: Safeguard, risk_id: UUID) -> bool:
    return any(effect["risk_id"] == str(risk_id) for effect in row.effects)


def _drop(order: list[str], before: str, after: str) -> int:
    return max(0, order.index(before) - order.index(after))


def _first_line(error: ValueError) -> str:
    details = getattr(error, "errors", None)  # a Pydantic error lists its own messages
    return details()[0]["msg"] if details else str(error)
