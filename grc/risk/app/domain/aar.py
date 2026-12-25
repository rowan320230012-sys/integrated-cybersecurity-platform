"""Response times of an incident against targets, and rule-based advice (M12-04). No AI model."""
from datetime import datetime
from typing import Literal

from pydantic import BaseModel

from grc.risk.app.domain.methodologies.common import load

RULES = load("response_targets")
SPANS = {"mttd": ("first_event_at", "detected_at"), "mttc": ("detected_at", "contained_at"),
         "mttr": ("detected_at", "resolved_at")}


class Metric(BaseModel):
    name: Literal["mttd", "mttc", "mttr"]
    seconds: float | None
    target_seconds: int
    result: Literal["MET", "MISSED", "NOT_AVAILABLE"]
    text: str


def measure(times: dict[str, datetime | None], tier: int) -> list[Metric]:
    """Exactly on the target counts as met. A missing time is never guessed."""
    result = []
    for name, (start, end) in SPANS.items():
        target = RULES["minutes_by_tier"][str(tier)][name] * 60
        missing = [field for field in (start, end) if times.get(field) is None]
        if missing:
            seconds, outcome = None, "NOT_AVAILABLE"
            text = f"Not available: {' and '.join(missing)} missing"
        else:
            seconds = (times[end] - times[start]).total_seconds()
            outcome = "MET" if seconds <= target else "MISSED"
            text = f"{span(seconds)}, target {span(target)}"
        result.append(Metric(name=name, seconds=seconds, target_seconds=target, result=outcome,
                             text=text))
    return result


def span(seconds: float) -> str:
    """Rounded down for reading only; comparisons use the exact value."""
    whole = int(seconds)
    parts = [(whole // 86400, "d"), (whole // 3600 % 24, "h"), (whole // 60 % 60, "min"),
             (whole % 60, "s")]
    return " ".join(f"{number} {unit}" for number, unit in parts if number) or "0 s"


def advice(found: dict[str, list[str]]) -> list[dict]:
    """`found`: for each rule in the config that applies, the facts behind it."""
    return [{"rule": rule, "policy": policy, "recommendation": text, "because": found[rule]}
            for rule, (policy, text) in RULES["recommendations"].items() if found.get(rule)]
