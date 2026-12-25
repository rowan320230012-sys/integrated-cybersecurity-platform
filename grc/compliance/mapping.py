"""M09-01 and M09-02: many-to-many mapping with a written reason and clause evidence.

No similarity score is used. The relationship follows from which requirements (facets)
each clause states:
  Equivalent            same requirements AND same kind of data or system
  Overlapping           same requirements but different scope, or one contains the other
  Partially Overlapping some shared, and each also has its own
  Framework-Specific    no clause in any other framework shares a requirement
"""
import json
import re
from itertools import combinations

from grc.compliance import store
from grc.compliance.facets import FACETS, plain

EQUIVALENT, OVERLAPPING, PARTIAL, SPECIFIC = "Equivalent", "Overlapping", "Partially Overlapping", "Framework-Specific"
RELATIONS = (EQUIVALENT, OVERLAPPING, PARTIAL, SPECIFIC)


def cite(clause: dict) -> str:
    return f"{clause['framework']} {clause['ref']}"


def evidence(clause: dict, facets: set) -> list[str]:
    return [s["text"] for s in clause["statements"] if facets & set(s["facets"])]


NUMBERS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9,
           "ten": 10, "twelve": 12, "fifteen": 15, "twenty four": 24, "thirty": 30, "sixty": 60,
           "seventy two": 72, "ninety": 90}
PERIOD = re.compile(rf"\b(?:\d+|{'|'.join(n.replace(' ', '[- ]') for n in NUMBERS)})"
                    r"[- ](?:(?:working|business|calendar) )?(?:hour|day|month|year)s?\b", re.IGNORECASE)
HOURS = {"hour": 1, "day": 24, "month": 730, "year": 8760}
SHORTER = {"incident.notify_authority", "incident.72h", "incident.notify_subject"}  # a shorter limit is stricter
LONGER = {"log.retain", "data.retain"}  # a longer period is stricter


def periods(clause: dict, facet: str) -> list[str]:
    """Time limits written in the sentences that carry this requirement."""
    found = [m.lower() for s in clause["statements"] if facet in s["facets"] for m in PERIOD.findall(s["text"])]
    return list(dict.fromkeys(found))


def time_limits(a: dict, b: dict, shared: set) -> list[str]:
    out = []
    for facet in sorted(shared):
        pa, pb = periods(a, facet), periods(b, facet)
        if set(pa) != set(pb):
            out.append(f"Check the time limits to {FACETS[facet][1]}: {cite(a)} states {', '.join(pa) or 'none'}; "
                       f"{cite(b)} states {', '.join(pb) or 'none'}.")
    return out


def hours(period: str) -> int | None:
    """Length of a period. Working days depend on holidays, so they have no fixed length."""
    *number, unit = re.split(r"[- ]", period.lower())
    if {"working", "business"} & set(number):
        return None
    number = " ".join(n for n in number if n != "calendar")
    return (int(number) if number.isdigit() else NUMBERS[number]) * HOURS[unit.rstrip("s")]


def strictest(limits: list[str], facet: str) -> int | None:
    """In hours, or None if the limits cannot be ordered safely."""
    lengths = [hours(p) for p in limits]
    if not lengths or None in lengths or facet not in SHORTER | LONGER:
        return None
    return min(lengths) if facet in SHORTER else max(lengths)


def unmet_limit(a_name: str, a_clauses: list[dict], b: dict, facet: str) -> str:
    """Why meeting framework A would not meet the time limit of clause b, or an empty string."""
    wanted = periods(b, facet)
    have = list(dict.fromkeys(p for c in a_clauses for p in periods(c, facet)))
    if not wanted or set(wanted) <= set(have):
        return ""
    want, got = strictest(wanted, facet), strictest(have, facet)
    if want is not None and got is not None and (got <= want if facet in SHORTER else got >= want):
        return ""
    return (f"the time limit to {FACETS[facet][1]}: {b['framework']} states {', '.join(wanted)}; "
            f"{a_name} states {', '.join(have) or 'none'}")


def compare(a: dict, b: dict) -> dict | None:
    fa, fb = set(a["facets"]), set(b["facets"])
    shared = fa & fb
    if not shared:
        return None
    only_a, only_b = fa - fb, fb - fa
    same_scope = a["scope"] == b["scope"]
    if not only_a and not only_b:
        relation = EQUIVALENT if same_scope else OVERLAPPING
    elif not only_a or not only_b:
        relation = OVERLAPPING
    else:
        relation = PARTIAL
    reason = [f"Both require the organisation to {plain(shared)}."]
    if not same_scope:
        reason.append(f"Their scope differs: {cite(a)} covers {a['scope']}, {cite(b)} covers {b['scope']}.")
    reason += time_limits(a, b, shared)
    if only_a:
        reason.append(f"Only {cite(a)} also requires: {plain(only_a)}.")
    if only_b:
        reason.append(f"Only {cite(b)} also requires: {plain(only_b)}.")
    if only_a or only_b:
        reason.append("Meeting the narrower clause alone leaves the extra requirements open.")
    # the id ignores direction, so a saved decision shows in both views and after a restart
    return {"id": "|".join(sorted((a["id"], b["id"]))), "a": a, "b": b, "relation": relation, "shared": sorted(shared),
            "rationale": " ".join(reason), "evidence_a": evidence(a, shared),
            "evidence_b": evidence(b, shared), "source": "rules"}


def mappings(framework_a: str = "", framework_b: str = "") -> list[dict]:
    reviews, out = store.reviews(), []
    for a, b in combinations(store.clauses(), 2):
        if a["framework"] == b["framework"]:
            continue
        if framework_a and framework_a not in (a["framework"], b["framework"]):
            continue
        if framework_b and framework_b not in (a["framework"], b["framework"]):
            continue
        if framework_a and b["framework"] == framework_a:
            a, b = b, a
        item = compare(a, b)
        if item:
            out.append(item)
    with store.connect() as con:
        for (data,) in con.execute("SELECT data FROM ai_mappings"):
            saved = json.loads(data)
            a, b = store.clause(saved["a_id"]), store.clause(saved["b_id"])
            names = {a["framework"], b["framework"]} if a and b else set()
            if names and {framework_a, framework_b} - {""} <= names:
                out.append({**saved, "a": a, "b": b})
    for item in out:
        item["review"] = reviews.get(item["id"], {"status": "proposed"})
    return out


def framework_specific() -> list[dict]:
    """Clauses with obligations that no other framework shares (or that need a person to read)."""
    everything = store.clauses()
    out = []
    for c in everything:
        has_duty = c["facets"] or any(s.get("obligation") for s in c["statements"])
        if has_duty and not any(set(c["facets"]) & set(o["facets"])
                                for o in everything if o["framework"] != c["framework"]):
            out.append({**c, "needs_review": not c["facets"]})
    return out
