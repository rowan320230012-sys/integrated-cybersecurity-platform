"""Usage metering (E05-01): calls, errors and response times for each part of the API.

Kept in memory, so the numbers start again at zero when the server restarts.
Two settings, both optional:
  CALL_BUDGET_PER_HOUR  max calls one role may make per clock hour (UTC); empty = no limit.
                        The admin role is never limited, so it can always read the usage page.
  PRICE_PER_1000_CALLS  a synthetic price used for the cost estimate; default 0.50.
"""
import os
import threading
from collections import deque
from datetime import datetime, timezone

MODULES = (("/api/v1/assets", "API-01 assets"), ("/api/v1/exercises", "API-02 exercises"),
           ("/api/v1/findings", "API-03 findings"), ("/api/v1/incidents", "API-04 incidents"),
           ("/api/v1/admin", "Admin"))
_lock = threading.Lock()
_modules: dict[str, dict] = {}
_roles: dict[str, int] = {}
_hour: dict = {"stamp": "", "calls": {}}
_since = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def reset() -> None:
    global _since
    with _lock:
        _modules.clear(), _roles.clear()
        _hour.update(stamp="", calls={})
        _since = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def module_of(path: str) -> str | None:
    for prefix, name in MODULES:
        if path == prefix or path.startswith(prefix + "/"):
            return name
    return None


def _this_hour() -> dict:
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H")
    if _hour["stamp"] != stamp:
        _hour.update(stamp=stamp, calls={})
    return _hour["calls"]


def record(path: str, role: str | None, status: int, ms: float) -> None:
    name = module_of(path)
    if name is None:
        return
    with _lock:
        item = _modules.setdefault(name, {"calls": 0, "errors": 0, "total_ms": 0.0,
                                          "recent": deque(maxlen=500)})
        item["calls"] += 1
        item["errors"] += status >= 400
        item["total_ms"] += ms
        item["recent"].append(ms)
        if role:
            _roles[role] = _roles.get(role, 0) + 1
            hour = _this_hour()
            hour[role] = hour.get(role, 0) + 1


def budget() -> int | None:
    try:
        value = int(os.getenv("CALL_BUDGET_PER_HOUR", ""))
    except ValueError:
        return None
    return value if value > 0 else None


def over_budget(role: str) -> bool:
    limit = budget()
    if limit is None or role == "admin":
        return False
    with _lock:
        return _this_hour().get(role, 0) >= limit


def usage() -> dict:
    try:
        price = float(os.getenv("PRICE_PER_1000_CALLS", "0.50"))
    except ValueError:
        price = 0.50
    with _lock:
        modules = []
        for _, name in MODULES:
            item = _modules.get(name)
            if not item:
                continue
            ordered = sorted(item["recent"])
            modules.append({
                "module": name, "calls": item["calls"], "errors": item["errors"],
                "avg_ms": round(item["total_ms"] / item["calls"], 1),
                "p95_ms": round(ordered[int(0.95 * (len(ordered) - 1))], 1),
                "est_cost": round(item["calls"] * price / 1000, 4)})
        total = sum(m["calls"] for m in modules)
        return {"since": _since, "total_calls": total,
                "total_errors": sum(m["errors"] for m in modules),
                "price_per_1000_calls": price, "est_total_cost": round(total * price / 1000, 4),
                "budget_per_hour": budget(), "calls_this_hour": dict(_this_hour()),
                "modules": modules,
                "by_role": [{"role": r, "calls": c} for r, c in sorted(_roles.items())]}
