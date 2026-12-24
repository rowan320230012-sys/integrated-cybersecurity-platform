"""Scoring based on NIST SP 800-30 Rev. 1 (M10-01).

A person chooses the three input levels. The code only looks up Table G-5, then
Table I-2. This is the scoring step, not the full NIST assessment process.
"""
import json
from collections.abc import Sequence
from enum import Enum
from pathlib import Path
from uuid import UUID

from pydantic import BaseModel, ConfigDict

_FILES = Path(__file__).resolve().parents[3] / "config"
CONFIG = json.loads((_FILES / "nist_sp800_30.json").read_text(encoding="utf-8"))
# How verified findings change the inputs: a team assumption, not part of NIST.
RULE = json.loads((_FILES / "evidence_rules.json").read_text(encoding="utf-8"))["nist_sp_800_30"]


class Level(str, Enum):
    VERY_LOW = "very_low"
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"
    VERY_HIGH = "very_high"


class NistInputs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    likelihood_of_initiation_or_occurrence: Level
    likelihood_of_adverse_impact: Level
    impact: Level


class Step(BaseModel):
    """One lookup, so that a reader can repeat it in the NIST document."""
    table: str
    row: Level
    column: Level
    result: Level


class Adjustment(BaseModel):
    """An input that evidence changed, and which findings caused it."""
    rule: str
    field: str
    chosen: Level
    used: Level
    finding_ids: list[UUID]


class NistResult(BaseModel):
    adjustments: list[Adjustment]
    overall_likelihood: Level
    risk_level: Level
    steps: list[Step]


def _look_up(name: str, row: Level, column: Level) -> Step:
    table = CONFIG[name]
    cell = table["cells"][row.value][CONFIG["levels"].index(column.value)]
    return Step(table=table["table"], row=row, column=column, result=cell)


def _apply_findings(inputs: NistInputs, finding_ids: Sequence[UUID]):
    """Raise one input to the rule's level. It never lowers an input."""
    if not finding_ids:
        return inputs, []
    chosen = getattr(inputs, RULE["field"])
    used = max(chosen, Level(RULE["at_least"]), key=list(Level).index)
    return inputs.model_copy(update={RULE["field"]: used}), [Adjustment(
        rule=RULE["id"], field=RULE["field"], chosen=chosen, used=used,
        finding_ids=list(finding_ids))]


def assess(inputs: NistInputs, finding_ids: Sequence[UUID] = ()) -> NistResult:
    inputs, adjustments = _apply_findings(inputs, finding_ids)
    likelihood = _look_up("overall_likelihood", inputs.likelihood_of_initiation_or_occurrence,
                          inputs.likelihood_of_adverse_impact)
    risk = _look_up("level_of_risk", likelihood.result, inputs.impact)
    return NistResult(adjustments=adjustments, overall_likelihood=likelihood.result,
                      risk_level=risk.result, steps=[likelihood, risk])


Inputs = NistInputs
