"""M11-02: the optimizer against brute force, and every rule and reason on small cases."""
import random
from itertools import product
from time import monotonic

import pulp
import pytest

from grc.risk.app.domain.optimizer import (MAX_PER_RISK, MAX_SAFEGUARDS, Plan, Problem,
                                           Safeguard, Unsolved, all_packages, explain)


def problem(safeguards, gains):
    """gains = {"R1": {"A": 2, "AB": 3}}: letters are safeguards, missing sets give the best
    of their parts."""
    packages = {}
    for risk, known in gains.items():
        members = sorted(set("".join(known)))
        packages[risk] = {some: max([gain for part, gain in known.items() if set(part) <= some],
                                    default=0) for some in all_packages(members)}
    return Problem(safeguards, packages)


def one(name, cost, requires="", excludes=""):
    return Safeguard(name, name, cost, frozenset(requires), frozenset(excludes))


def brute(p: Problem, budget, include=None):
    """Try every combination, with no solver."""
    names, best = list(p.safeguards), None
    for bits in product((0, 1), repeat=len(names)):
        chosen = frozenset(name for name, bit in zip(names, bits, strict=True) if bit)
        if p.allowed(chosen) and p.cost(chosen) <= budget and (not include or include in chosen):
            key = (-p.reduction(chosen), p.cost(chosen), len(chosen))
            best = min(best or key, key)
    return best


def key(plan: Plan | None):
    return plan and (-plan.reduction, plan.cost, len(plan.chosen))


def random_problem(rng, most_cost):
    names = "ABCDEFGH"[:rng.randint(1, 8)]
    safeguards = []
    for place, name in enumerate(names):
        others = names[:place]
        requires = rng.sample(others, min(len(others), rng.choice([0, 0, 0, 1, 2])))
        free = [other for other in others if other not in requires]
        excludes = rng.sample(free, min(len(free), rng.choice([0, 0, 0, 1])))
        safeguards.append(one(name, rng.randint(0, most_cost), requires, excludes))
    packages = {}
    for risk in range(rng.randint(1, 4)):
        members = sorted(rng.sample(names, rng.randint(1, min(4, len(names)))))
        packages[f"R{risk}"] = {some: rng.randint(0, 4) if some else 0
                                for some in all_packages(members)}
    return Problem(safeguards, packages)


@pytest.mark.parametrize("seed", range(60))
def test_equals_brute_force(seed):
    rng = random.Random(seed)
    p = random_problem(rng, rng.choice([3, 20, 1000, 10_000_000]))
    total = sum(s.cost for s in p.safeguards.values())
    budget = rng.choice([0, total // 3, total // 2, total])
    plan = p.best(budget)
    assert key(plan) == brute(p, budget)
    assert p.allowed(plan.chosen) and plan.cost <= budget
    include = rng.choice(list(p.safeguards))
    assert key(p.best(budget, include=include)) == brute(p, budget, include)


def test_every_budget_of_one_case():
    """More budget never gives less reduction, and no budget is ever exceeded."""
    p = problem([one("A", 4), one("B", 5), one("C", 7), one("D", 3, requires="A")],
                {"R1": {"A": 1, "B": 2}, "R2": {"C": 3, "D": 2}})
    last = 0
    for budget in range(0, 21):
        plan = p.best(budget)
        assert key(plan) == brute(p, budget) and plan.cost <= budget
        assert plan.reduction >= last
        last = plan.reduction
    assert last == 5


def test_the_best_ratio_is_not_always_the_best_plan():
    """A has the best reduction per cost, but B with C is better. A greedy method fails here."""
    p = problem([one("A", 3), one("B", 5), one("C", 5)],
                {"R1": {"A": 2}, "R2": {"B": 3}, "R3": {"C": 3}})
    assert p.best(10).chosen == {"B", "C"}


def test_exact_budget_and_one_less():
    p = problem([one("A", 9_999_999), one("B", 9_999_998)], {"R1": {"A": 1}, "R2": {"B": 1}})
    assert p.best(19_999_997).chosen == {"A", "B"}
    assert p.best(19_999_996).chosen == {"B"}


def test_overlap_is_not_counted_twice():
    p = problem([one("A", 5), one("B", 5)], {"R1": {"A": 2, "B": 2, "AB": 2}})
    assert key(p.best(10)) == (-2, 5, 1)


def test_two_that_only_work_together():
    p = problem([one("A", 5), one("B", 5)], {"R1": {"A": 0, "B": 0, "AB": 2}})
    assert p.best(9).chosen == frozenset() and p.best(10).chosen == {"A", "B"}


def test_nothing_useless_is_chosen_even_if_free():
    p = problem([one("A", 0), one("B", 0)], {"R1": {"A": 1}, "R2": {"B": 0}})
    assert p.best(100).chosen == {"A"}


def test_same_input_same_plan():
    p = random_problem(random.Random(5), 10)
    assert len({p.best(20) for _ in range(4)}) == 1


def test_empty_cases():
    assert Problem([], {}).best(10) == Plan(frozenset(), 0, 0)
    assert problem([one("A", 5)], {"R1": {"A": 1}}).best(0).chosen == frozenset()


def test_next_budget():
    p = problem([one("A", 4), one("B", 9)], {"R1": {"A": 1}, "R2": {"B": 1}})
    assert p.best(5).reduction == 1
    assert p.best(None, at_least=2).cost == 13
    assert p.best(None, at_least=3) is None


def test_reasons():
    p = problem([one("A", 5), one("B", 6), one("C", 50), one("D", 1), one("E", 4, excludes="A"),
                 one("F", 1, requires="A"), one("G", 1, requires="Z"), one("H", 45, requires="B")],
                {"R1": {"A": 2, "B": 2, "E": 1}, "R2": {"C": 3}, "R3": {"D": 0}, "R4": {"F": 1},
                 "R5": {"G": 1}, "R6": {"H": 1}})
    plan = p.best(20)
    assert plan.chosen == {"A", "F"}
    why = explain(p, plan, 20)
    assert why["A"] == ("Without it the plan reduces risk by 0 level(s) instead of 3. "
                        "Required by: F.")
    assert why["F"] == "Without it the plan reduces risk by 2 level(s) instead of 3."
    assert "same reduction of 3 level(s), but costs 12 instead of 6" in why["B"]
    assert why["C"] == "Over budget: it costs 50, and the budget is 20."
    assert "does not lower the level of any risk" in why["D"]
    assert "cannot be combined with the chosen A" in why["E"] and "by 2 level(s) for 10" in why["E"]
    assert "not available" in why["G"]
    assert "costs 51 together with what it requires (B)" in why["H"]


def test_requirements_that_exclude_each_other():
    p = problem([one("A", 1), one("B", 1, excludes="A"), one("C", 1, requires="AB")],
                {"R1": {"C": 4}})
    plan = p.best(100)
    assert plan.chosen == frozenset() and "never be chosen" in explain(p, plan, 100)["C"]


def test_a_wrong_answer_of_the_solver_is_never_used(monkeypatch):
    p = problem([one("A", 5)], {"R1": {"A": 1}})
    monkeypatch.setattr(Problem, "_ask_solver", lambda *_: frozenset("A"))
    with pytest.raises(Unsolved):
        p.best(4)


def test_a_solver_that_fails_or_is_too_slow_is_reported(monkeypatch):
    p = problem([one("A", 5)], {"R1": {"A": 1}})
    p.deadline = monotonic() - 1
    with pytest.raises(Unsolved, match="in time"):
        p.best(5)

    def broken(*_args, **_kwargs):
        raise pulp.PulpSolverError("synthetic")
    p.deadline = monotonic() + 10
    monkeypatch.setattr(pulp.LpProblem, "solve", broken)
    with pytest.raises(Unsolved, match="did not run"):
        p.best(5)


def test_largest_allowed_size_ends_in_time():
    rng, names = random.Random(1), [f"S{number:02}" for number in range(MAX_SAFEGUARDS)]
    safeguards = [Safeguard(name, name, rng.randint(1, 10_000_000)) for name in names]
    packages = {}
    for risk in range(50):
        gain = {name: rng.randint(0, 2) for name in rng.sample(names, MAX_PER_RISK)}
        packages[f"R{risk}"] = {some: min(4, sum(gain[name] for name in some))
                                for some in all_packages(sorted(gain))}
    p, budget = Problem(safeguards, packages), sum(s.cost for s in safeguards) // 3
    plan = p.best(budget)
    assert plan.cost <= budget and len(explain(p, plan, budget)) == MAX_SAFEGUARDS
