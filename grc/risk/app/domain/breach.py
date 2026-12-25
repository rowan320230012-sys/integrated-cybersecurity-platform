"""Breach notification clocks (M12-03). Every deadline comes from config/breach_rules.json, which
names the article of the law. No number in the law: no countdown here. No database."""
from datetime import date, datetime, time, timedelta
from typing import Annotated, Literal
from zoneinfo import ZoneInfo

from pydantic import BaseModel, ConfigDict, Field, model_validator

from grc.risk.app.domain.methodologies.common import load

Risk = Literal["unknown", "unlikely", "risk", "high"]
Status = Literal["NOT_NEEDED", "WAITING", "IMMEDIATE", "NO_FIXED_DEADLINE", "RUNNING", "WARNING",
                 "OVERDUE", "SENT_ON_TIME", "SENT_LATE", "SENT"]
OPEN = ("WAITING", "IMMEDIATE", "NO_FIXED_DEADLINE", "RUNNING", "WARNING", "OVERDUE")
_DAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
_strict = ConfigDict(extra="forbid")


class Duty(BaseModel):
    model_config = _strict
    id: str
    to: str
    from_: str = Field(alias="from")  # "aware", or another duty of the same law
    amount: Annotated[int, Field(strict=True, gt=0)] | None
    unit: Literal["hours", "working_days"] | None
    not_needed_if_risk: list[Risk]
    immediate_if_national_security: bool = False
    reason_if_late: bool
    source: Annotated[str, Field(min_length=10)]
    text: Annotated[str, Field(min_length=10)]

    @model_validator(mode="after")
    def number_with_unit(self):
        if (self.amount is None) != (self.unit is None):
            raise ValueError(f"{self.id}: amount and unit belong together")
        return self


class Regime(BaseModel):
    model_config = _strict
    id: str
    name: str
    standard: str
    checked_on: date
    applies_note: str
    duties: Annotated[list[Duty], Field(min_length=1)]

    @model_validator(mode="after")
    def known_starts(self):
        seen = {"aware"}
        for duty in self.duties:
            if duty.from_ not in seen or duty.id in seen:
                raise ValueError(f"{self.id}.{duty.id}: wrong start or repeated ID")
            seen.add(duty.id)
        return self


class Calendar(BaseModel):
    model_config = _strict
    timezone: str
    weekend: Annotated[list[Literal[_DAYS]], Field(max_length=6)]
    holidays: list[date]
    status: str


class Rules(BaseModel):
    model_config = _strict
    note: str
    warn_hours: Annotated[int, Field(ge=0)]
    warn_status: str
    calendar: Calendar
    regimes: list[Regime]


RULES = Rules.model_validate(load("breach_rules"))
REGIMES = {regime.id: regime for regime in RULES.regimes}


class Clock(BaseModel):
    regime: str
    regime_name: str
    duty: str
    to: str
    status: Status
    starts_at: datetime | None
    deadline: datetime | None
    seconds_left: int | None  # negative: this much too late. None: no countdown
    sent_at: datetime | None
    text: str
    source: str


def working_days_after(start: datetime, days: int, calendar: Calendar) -> datetime:
    """End of the last working day. The day of the start itself is not counted."""
    zone = ZoneInfo(calendar.timezone)
    day = start.astimezone(zone).date()
    while days:
        day += timedelta(days=1)
        if _DAYS[day.weekday()] not in calendar.weekend and day not in calendar.holidays:
            days -= 1
    return datetime.combine(day, time(23, 59, 59), zone).astimezone(start.tzinfo)


def clocks(regime_ids: list[str], aware_at: datetime, risk: Risk, national_security: bool,
           sent: dict[tuple[str, str], datetime], now: datetime,
           rules: Rules = RULES) -> list[Clock]:
    """Calculated again at every view from the stored facts, so a clock never stops by itself."""
    result = []
    for regime in rules.regimes:
        if regime.id not in regime_ids:
            continue
        for duty in regime.duties:
            sent_at = sent.get((regime.id, duty.id))
            start = aware_at if duty.from_ == "aware" else sent.get((regime.id, duty.from_))
            at_once = duty.immediate_if_national_security and national_security
            deadline = None
            if start and duty.amount and not at_once:
                deadline = (start + timedelta(hours=duty.amount) if duty.unit == "hours" else
                            working_days_after(start, duty.amount, rules.calendar))
            if sent_at:
                status = ("SENT" if deadline is None else
                          "SENT_ON_TIME" if sent_at <= deadline else "SENT_LATE")
            elif risk in duty.not_needed_if_risk:
                status, deadline = "NOT_NEEDED", None
            elif start is None:
                status = "WAITING"
            elif at_once:
                status = "IMMEDIATE"
            elif deadline is None:
                status = "NO_FIXED_DEADLINE"
            elif now > deadline:
                status = "OVERDUE"
            else:
                status = ("WARNING" if deadline - now <= timedelta(hours=rules.warn_hours)
                          else "RUNNING")
            left = (deadline - (sent_at or now)).total_seconds() if deadline else None
            result.append(Clock(
                regime=regime.id, regime_name=regime.name, duty=duty.id, to=duty.to,
                status=status, starts_at=start, deadline=deadline,
                seconds_left=None if left is None else int(left // 1), sent_at=sent_at,
                text=duty.text, source=duty.source))
    return result
