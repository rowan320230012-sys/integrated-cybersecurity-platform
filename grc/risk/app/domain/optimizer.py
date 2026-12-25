"""Choose the safeguards with the most risk reduction within a budget (M11-02).

Integer linear programming with PuLP and its CBC solver. CBC calculates with decimals, so every
plan is checked again here with whole numbers. No database and no knowledge of risk methods here.

For every risk the model picks exactly one *package*: the set of chosen safeguards that act on
it. The reduction of each package was looked up before, so safeguards that overlap are not
counted twice.
"""
from dataclasses import dataclass
from itertools import combinations
from math import gcd
from time import monotonic

import pulp

# Limits that were measured, so that a run with all its reasons ends in time.
MAX_SAFEGUARDS = 20  # per method
MAX_PER_RISK = 5  # 2 ** 5 packages
MAX_SECONDS = 45  # for one run, reasons included


@dataclass(frozen=True)
class Safeguard:
    id: str
    name: str
    cost: int
    requires: frozenset[str] = frozenset()  # all of these must be chosen too
    excludes: frozenset[str] = frozenset()  # none of these may be chosen too


@dataclass(frozen=True)
class Plan:
    chosen: frozenset[str]
    reduction: int
    cost: int


TOO_SLOW = "The best plan was not proven in time. Use fewer safeguards"
SOLVER = f"PuLP {pulp.__version__} with CBC"


class Unsolved(Exception):
    """The solver could not prove the best plan within its limit."""


class Problem:
    """`packages`: for each risk, the reduction in levels for every set of its safeguards."""

    def __init__(self, safeguards: list[Safeguard],
                 packages: dict[str, dict[frozenset[str], int]]):
        self.safeguards = {s.id: s for s in safeguards}
        self.packages = packages
        self.deadline = monotonic() + MAX_SECONDS
        self.members = {risk: frozenset().union(*sets) for risk, sets in packages.items()}

    def reduction(self, chosen: frozenset[str]) -> int:
        return sum(sets[chosen & self.members[risk]] for risk, sets in self.packages.items())

    def cost(self, chosen: frozenset[str]) -> int:
        return sum(self.safeguards[one].cost for one in chosen)

    def allowed(self, chosen: frozenset[str]) -> bool:
        return all(self.safeguards[one].requires <= chosen
                   and not self.safeguards[one].excludes & chosen for one in chosen)

    def best(self, budget: int | None, include: str | None = None,
             at_least: int | None = None, fewest: bool = True) -> Plan | None:
        """Most reduction, then lowest cost, then fewest safeguards. None: no such plan.
        With `at_least`: the cheapest plan that reaches this reduction."""
        if include and include not in self.safeguards:
            return None
        refused: list[frozenset[str]] = []
        if at_least is None:
            most = self._solve("reduction", budget, include, 0, None, refused)
            if most is None:
                return None
            at_least = most.reduction
        cheapest = self._solve("cost", budget, include, at_least, None, refused)
        if cheapest is None or not fewest:
            return cheapest
        return self._solve("count", cheapest.cost, include, at_least, cheapest, refused)

    def _solve(self, goal: str, budget: int | None, include: str | None, at_least: int,
               start: Plan | None, refused: list[frozenset[str]]) -> Plan | None:
        while True:
            chosen = self._ask_solver(goal, budget, include, at_least, refused)
            if chosen is None:
                return start
            plan = Plan(chosen, self.reduction(chosen), self.cost(chosen))
            # Checked without the solver: a plan that breaks a rule is refused and never shown.
            if (self.allowed(chosen) and plan.reduction >= at_least
                    and (budget is None or plan.cost <= budget)
                    and (include is None or include in chosen)):
                return plan
            if chosen in refused or len(refused) >= 50:
                raise Unsolved("The solver found no plan that passes the exact check")
            refused.append(chosen)

    def _ask_solver(self, goal: str, budget: int | None, include: str | None, at_least: int,
                    refused: list[frozenset[str]]) -> frozenset[str] | None:
        model = pulp.LpProblem("safeguards", pulp.LpMinimize)
        pick = {one: pulp.LpVariable(f"s{place}", cat=pulp.LpBinary)
                for place, one in enumerate(self.safeguards)}
        gain = []
        for number, (risk, sets) in enumerate(self.packages.items()):
            if len(self.members[risk]) < 2:  # nothing to combine, so no package is needed
                gain += [sets[some] * pick[one] for some in sets for one in some if sets[some]]
                continue
            use = {package: pulp.LpVariable(f"r{number}_{place}", cat=pulp.LpBinary)
                   for place, package in enumerate(sets)}
            model += pulp.lpSum(use.values()) == 1
            for one in sorted(self.members[risk]):
                model += pulp.lpSum(var for package, var in use.items()
                                    if one in package) == pick[one]
            gain += [sets[package] * var for package, var in use.items() if sets[package]]
        # Smaller numbers are safer for the solver, so divide by what all costs share.
        share = gcd(*(one.cost for one in self.safeguards.values())) or 1
        cost = pulp.lpSum(one.cost // share * pick[one.id] for one in self.safeguards.values())
        model.setObjective({"reduction": -pulp.lpSum(gain), "cost": cost,
                            "count": pulp.lpSum(pick.values())}[goal])
        if gain:
            model += pulp.lpSum(gain) >= at_least
        elif at_least > 0:
            return None
        if budget is not None:
            model += cost <= budget // share
        if include:
            model += pick[include] == 1
        for one in self.safeguards.values():
            for other in sorted(one.requires):
                model += pick[one.id] <= pick.get(other, 0)  # 0: it is not available
            for other in sorted(one.excludes & pick.keys()):
                model += pick[one.id] + pick[other] <= 1
        for chosen in refused:
            model += pulp.lpSum(1 - var if one in chosen else var
                                for one, var in pick.items()) >= 1
        left = self.deadline - monotonic()
        if left <= 0:
            raise Unsolved(TOO_SLOW)
        # CBC uses one thread unless told otherwise, so the same input gives the same plan. Do not
        # pass threads=1: on Windows CBC then sometimes never ends and ignores the time limit.
        # Without cuts these small models are solved faster, and still to the proven best.
        try:
            model.solve(pulp.PULP_CBC_CMD(msg=False, gapRel=0, gapAbs=0, options=["cuts off"],
                                          timeLimit=max(1, round(left))))
        except pulp.PulpSolverError:
            raise Unsolved("The solver did not run correctly") from None
        if model.status == pulp.LpStatusInfeasible:
            return None
        if model.sol_status != pulp.LpSolutionOptimal:
            raise Unsolved(TOO_SLOW)
        return frozenset(one for one, var in pick.items() if (var.value() or 0) > 0.5)


def all_packages(members: list[str]) -> list[frozenset[str]]:
    return [frozenset(some) for size in range(len(members) + 1)
            for some in combinations(members, size)]


def explain(problem: Problem, plan: Plan, budget: int) -> dict[str, str]:
    """Why each safeguard was chosen or not. Every reason is calculated, not guessed."""
    return {one: _why_chosen(problem, plan, one) if one in plan.chosen
            else _why_not(problem, plan, one, budget) for one in problem.safeguards}


def _names(problem: Problem, some) -> str:
    return ", ".join(sorted(problem.safeguards[one].name for one in some))


def _why_chosen(problem: Problem, plan: Plan, one: str) -> str:
    left, needed_by = plan.chosen - {one}, set()
    while more := {s for s in left if not problem.safeguards[s].requires <= left}:
        needed_by |= more
        left -= more
    lost = plan.reduction - problem.reduction(left)
    text = f"Without it the plan reduces risk by {plan.reduction - lost} level(s) instead of " \
           f"{plan.reduction}."
    if needed_by:
        text += f" Required by: {_names(problem, needed_by)}."
    return text


def _why_not(problem: Problem, plan: Plan, one: str, budget: int) -> str:
    safeguard = problem.safeguards[one]
    if safeguard.requires - problem.safeguards.keys():
        return "It requires a safeguard that is not available in this run."
    other = problem.best(budget, include=one, fewest=False)
    if other is None:
        cheapest = problem.best(None, include=one, at_least=0, fewest=False)
        if cheapest is None:
            return "It can never be chosen: what it requires is excluded or not available."
        extra = _names(problem, cheapest.chosen - {one})
        return (f"Over budget: it costs {cheapest.cost}"
                f"{f' together with what it requires ({extra})' if extra else ''}, "
                f"and the budget is {budget}.")
    text = ""
    if clash := {s for s in plan.chosen if s in safeguard.excludes
                 or one in problem.safeguards[s].excludes}:
        text = f"It cannot be combined with the chosen {_names(problem, clash)}. "
    if all(sets[package] == sets[package - {one}] for sets in problem.packages.values()
           for package in sets):
        return text + "It does not lower the level of any risk, alone or in a combination."
    if other.reduction < plan.reduction:
        return text + (f"The best plan with it reduces risk by {other.reduction} level(s) for "
                       f"{other.cost}. The chosen plan reduces it by {plan.reduction} for "
                       f"{plan.cost}.")
    if other.cost > plan.cost:
        return text + (f"The best plan with it reaches the same reduction of {plan.reduction} "
                       f"level(s), but costs {other.cost} instead of {plan.cost}.")
    return text + ("A plan with it is equally good in reduction and cost. The chosen plan uses "
                   "no more safeguards.")
