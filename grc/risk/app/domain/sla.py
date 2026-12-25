"""Vendor SLAs (M12-02): numbers against the BIA, and a scan for vague clauses. No database."""
import re
from datetime import date
from decimal import Decimal
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from grc.risk.app.domain.bia import MoreThanZero, RecoveryTimes
from grc.risk.app.domain.methodologies.common import load

RULES = load("sla_rules")
Period = Literal["month", "quarter", "year"]


class Terms(BaseModel):
    """What the contract promises. Empty: the contract does not say it."""
    model_config = ConfigDict(extra="forbid")
    valid_from: date
    valid_until: date
    uptime_percent: Annotated[Decimal, Field(gt=0, le=100, decimal_places=4)] | None = None
    uptime_period: Period | None = None
    resolution_minutes: MoreThanZero | None = None
    breach_notice_minutes: MoreThanZero | None = None

    @model_validator(mode="after")
    def complete(self):
        if self.valid_until < self.valid_from:
            raise ValueError("valid_until is before valid_from")
        if (self.uptime_percent is None) != (self.uptime_period is None):
            raise ValueError("uptime needs both a percentage and a period")
        return self


class Gap(BaseModel):
    id: str
    text: str


def allowed_downtime(percent: Decimal, minutes: int) -> Decimal:
    """Minutes the vendor may be down in a period without breaking the promise."""
    return minutes * (100 - percent) / 100


def check_terms(terms: Terms, assets: dict[str, tuple[RecoveryTimes, bool]],
                today: date) -> list[Gap]:
    """`assets`: for each host name, its recovery times and whether it holds personal data."""
    gaps = []
    if not terms.valid_from <= today <= terms.valid_until:
        gaps.append(Gap(id="not_in_force", text=f"In force from {terms.valid_from} to "
                                                f"{terms.valid_until}, not today"))
    down = None
    if terms.uptime_percent is None:
        gaps.append(Gap(id="no_uptime", text="No uptime is promised"))
    else:
        days = RULES["period_days"][terms.uptime_period]
        down = allowed_downtime(terms.uptime_percent, days * 24 * 60)
    if terms.resolution_minutes is None:
        gaps.append(Gap(id="no_resolution", text="No time limit for restoring the service"))
    for name, (times, personal) in assets.items():
        if down is not None and down > times.mtd_minutes:
            gaps.append(Gap(id="uptime_above_mtd", text=(
                f"{name}: {_short(terms.uptime_percent)}% per {terms.uptime_period} allows "
                f"{_short(down)} min of downtime, which could be one outage. "
                f"MTD {times.mtd_minutes} min")))
        if terms.resolution_minutes and terms.resolution_minutes > times.rto_minutes:
            gaps.append(Gap(id="resolution_above_rto", text=(
                f"{name}: the vendor may take {terms.resolution_minutes} min, "
                f"RTO {times.rto_minutes} min")))
    if terms.breach_notice_minutes is None and any(personal for _, personal in assets.values()):
        gaps.append(Gap(id="no_breach_notice", text=(
            "No time limit for telling us about a data breach, although it supports systems "
            "with personal data")))
    return gaps


class Measured(BaseModel):
    actual_percent: str
    allowed_minutes: str | None
    met: bool | None  # None: no uptime was promised


def measure(percent: Decimal | None, start: date, end: date, downtime_minutes: int) -> Measured:
    """Compared exactly, before any rounding. Both days are included."""
    minutes = ((end - start).days + 1) * 24 * 60
    allowed = None if percent is None else allowed_downtime(percent, minutes)
    return Measured(actual_percent=_short(100 - Decimal(downtime_minutes) * 100 / minutes),
                    allowed_minutes=None if allowed is None else _short(allowed),
                    met=None if allowed is None else downtime_minutes <= allowed)


def _short(value: Decimal) -> str:
    return f"{value:.4f}".rstrip("0").rstrip(".")


class Clause(BaseModel):
    topics: list[str]
    text: str
    problems: list[str]


class Scan(BaseModel):
    topics: dict[str, Literal["clear", "flagged", "missing", "not_mentioned"]]
    clauses: list[Clause]  # about a topic, or hard to enforce


def scan(text: str) -> Scan:
    """Fixed word lists, so the same text always gives the same answer."""
    clauses = []
    for part in _split(text):
        about = [name for name, topic in RULES["topics"].items() if _has(topic["about"], part)]
        weak = _all(RULES["unenforceable"], part)
        if not about and not weak:
            continue
        problems = [f"Vague: \"{found}\"" for found in _all(RULES["vague"], part)]
        problems += [f"Hard to enforce: \"{found}\"" for found in weak]
        own = {name: [f"{name.replace('_', ' ').capitalize()}: {RULES['needs'][need][1]}"
                      for need in RULES["topics"][name]["needs"]
                      if not re.search(RULES["needs"][need][0], part, re.IGNORECASE)]
               for name in about}
        clauses.append((part, problems, own))
    topics = {}
    for name, topic in RULES["topics"].items():
        mine = [problems + own[name] for _, problems, own in clauses if name in own]
        topics[name] = ("clear" if any(not p for p in mine) else "flagged" if mine
                        else "missing" if topic["required"] else "not_mentioned")
    return Scan(topics=topics, clauses=[
        Clause(topics=list(own), text=part, problems=problems + _still_open(own, topics))
        for part, problems, own in clauses])


def _still_open(own: dict[str, list[str]], topics: dict[str, str]) -> list[str]:
    """A missing number is only a problem if no other clause gives it."""
    return [text for name, texts in own.items() if topics[name] != "clear" for text in texts]


def _split(text: str) -> list[str]:
    """Sentences and list items. A line break inside a sentence is not an end."""
    text = re.sub(r"\r\n?", "\n", text)
    text = re.sub(r"\n(?!\s*\n|\s*(\d+[.)]|[-*\u2022]|\([a-z]\)))", " ", text)
    parts = re.split(r"\n+|(?<=[.;!?])\s+(?=[A-Z(\d])", text)
    # The number of a list item is not an amount.
    parts = [re.sub(r"^\s*(\d+(\.\d+)*[.)]|\d+(\.\d+)+(?=\s+[A-Z])|[-*\u2022]|\([a-z]\))\s+", "",
                    part) for part in parts]
    return [clean for part in parts if (clean := " ".join(part.split())) and len(clean) > 3]


def _has(pattern: str, text: str) -> bool:
    return re.search(rf"\b(?:{pattern})\b", text, re.IGNORECASE) is not None


def _all(patterns: list[str], text: str) -> list[str]:
    return [match[0] for pattern in patterns
            if (match := re.search(rf"\b(?:{pattern})\b", text, re.IGNORECASE))]
