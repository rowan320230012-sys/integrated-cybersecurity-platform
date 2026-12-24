"""Scoring based on NIST SP 800-30 Rev. 1 (M10-01).

A person chooses the three input levels. The code only looks up Table G-5, then
Table I-2. This is the scoring step, not the full NIST assessment process.
"""
import json
from enum import Enum
from pathlib import Path

from pydantic import BaseModel, ConfigDict

CONFIG = json.loads((Path(__file__).resolve().parents[3] / "config" / "nist_sp800_30.json")
                    .read_text(encoding="utf-8"))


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


class NistResult(BaseModel):
    overall_likelihood: Level
    risk_level: Level
    steps: list[Step]


def _look_up(name: str, row: Level, column: Level) -> Step:
    table = CONFIG[name]
    cell = table["cells"][row.value][CONFIG["levels"].index(column.value)]
    return Step(table=table["table"], row=row, column=column, result=cell)


def assess(inputs: NistInputs) -> NistResult:
    likelihood = _look_up("overall_likelihood", inputs.likelihood_of_initiation_or_occurrence,
                          inputs.likelihood_of_adverse_impact)
    risk = _look_up("level_of_risk", likelihood.result, inputs.impact)
    return NistResult(overall_likelihood=likelihood.result, risk_level=risk.result,
                      steps=[likelihood, risk])
