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

from grc.risk.app.domain.methodologies.common import PatchEffect, patch_effect

_FILES = Path(__file__).resolve().parents[3] / "config"
CONFIG = json.loads((_FILES / "nist_sp800_30.json").read_text(encoding="utf-8"))
# How findings and containments change the inputs: team assumptions, not part of NIST.
RULES = json.loads((_FILES / "evidence_rules.json").read_text(encoding="utf-8"))["nist_sp_800_30"]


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


class ContainmentAdjustment(BaseModel):
    """An input that executed containments lowered, for residual risk only."""
    rule: str
    field: str
    before: Level
    used: Level
    incident_ids: list[UUID]


class Residual(BaseModel):
    """The same lookups after containments and patches. Equal to inherent risk without them."""
    adjustments: list[ContainmentAdjustment]
    patch: PatchEffect | None
    overall_likelihood: Level
    risk_level: Level
    steps: list[Step]


class NistResult(BaseModel):
    """The first four fields are inherent risk."""
    adjustments: list[Adjustment]
    overall_likelihood: Level
    risk_level: Level
    steps: list[Step]
    residual: Residual


def _look_up(name: str, row: Level, column: Level) -> Step:
    table = CONFIG[name]
    cell = table["cells"][row.value][CONFIG["levels"].index(column.value)]
    return Step(table=table["table"], row=row, column=column, result=cell)


def _apply_findings(inputs: NistInputs, finding_ids: Sequence[UUID]):
    """Raise one input to the rule's level. It never lowers an input."""
    if not finding_ids:
        return inputs, []
    rule = RULES["verified_finding"]
    chosen = getattr(inputs, rule["field"])
    used = max(chosen, Level(rule["at_least"]), key=list(Level).index)
    return inputs.model_copy(update={rule["field"]: used}), [Adjustment(
        rule=rule["id"], field=rule["field"], chosen=chosen, used=used,
        finding_ids=list(finding_ids))]


def _apply_containments(inputs: NistInputs, incident_ids: Sequence[UUID]):
    """Lower one input by the rule's number of levels, however many containments there are."""
    if not incident_ids:
        return inputs, []
    rule = RULES["executed_containment"]
    before = getattr(inputs, rule["field"])
    used = list(Level)[max(0, list(Level).index(before) - rule["lower_by"])]
    return inputs.model_copy(update={rule["field"]: used}), [ContainmentAdjustment(
        rule=rule["id"], field=rule["field"], before=before, used=used,
        incident_ids=list(incident_ids))]


def _score(inputs: NistInputs) -> dict:
    likelihood = _look_up("overall_likelihood", inputs.likelihood_of_initiation_or_occurrence,
                          inputs.likelihood_of_adverse_impact)
    risk = _look_up("level_of_risk", likelihood.result, inputs.impact)
    return {"overall_likelihood": likelihood.result, "risk_level": risk.result,
            "steps": [likelihood, risk]}


def _after_evidence(inputs: NistInputs, finding_ids: Sequence[UUID],
                    contained_incident_ids: Sequence[UUID], patch: PatchEffect | None):
    """The inputs of residual risk, and what containments lowered."""
    if not (patch and not patch.open_finding_ids):
        inputs, _ = _apply_findings(inputs, finding_ids)
    return _apply_containments(inputs, contained_incident_ids)


def residual_inputs(inputs: NistInputs, finding_ids: Sequence[UUID],
                    contained_incident_ids: Sequence[UUID],
                    patched_finding_ids: Sequence[UUID]) -> NistInputs:
    return _after_evidence(inputs, finding_ids, contained_incident_ids,
                           patch_effect(finding_ids, patched_finding_ids))[0]


def residual_level(inputs: NistInputs) -> str:
    return _score(inputs)["risk_level"].value


def assess(inputs: NistInputs, finding_ids: Sequence[UUID] = (),
           contained_incident_ids: Sequence[UUID] = (),
           patched_finding_ids: Sequence[UUID] = ()) -> NistResult:
    patch = patch_effect(finding_ids, patched_finding_ids)
    after, lowered = _after_evidence(inputs, finding_ids, contained_incident_ids, patch)
    inputs, raised = _apply_findings(inputs, finding_ids)
    return NistResult(adjustments=raised, **_score(inputs),
                      residual=Residual(adjustments=lowered, patch=patch, **_score(after)))


Inputs = NistInputs
