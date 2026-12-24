"""BIA timeline rule (M12-01, SRS): RTO + WRT <= MTD. Calculation only, no database.

MTD: longest time the business can be without the system.
RTO: time to restore the system. WRT: time to check it and resume work.
RPO: how far back from the outage data may be lost. It looks backward, so it is
never part of the sum.
"""
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

# A technical limit of ours (ten years), so that every value fits in the database.
MAX_MINUTES = 5_256_000
# Whole minutes only: text, fractions and true/false are refused. Ranges as in M01's Asset.
MoreThanZero = Annotated[int, Field(strict=True, gt=0, le=MAX_MINUTES)]
ZeroOrMore = Annotated[int, Field(strict=True, ge=0, le=MAX_MINUTES)]


class RecoveryTimes(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mtd_minutes: MoreThanZero
    rto_minutes: MoreThanZero
    wrt_minutes: ZeroOrMore
    rpo_minutes: ZeroOrMore


class Timeline(BaseModel):
    recovery_minutes: int  # RTO + WRT
    margin_minutes: int  # MTD - (RTO + WRT); negative means the rule is broken
    valid: bool


def check(times: RecoveryTimes) -> Timeline:
    recovery = times.rto_minutes + times.wrt_minutes
    return Timeline(recovery_minutes=recovery, margin_minutes=times.mtd_minutes - recovery,
                    valid=recovery <= times.mtd_minutes)
