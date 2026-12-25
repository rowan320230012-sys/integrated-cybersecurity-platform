"""What every method except NIST shares: how evidence changes the inputs, and the result format.

How a level is found is different in each method and stays in its own module.
"""
import json
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, get_args
from uuid import UUID

from pydantic import BaseModel, ConfigDict, model_validator

_FILES = Path(__file__).resolve().parents[3] / "config"


def load(name: str) -> dict:
    return json.loads((_FILES / f"{name}.json").read_text(encoding="utf-8"))


ALL_RULES = load("evidence_rules")


class MethodInputs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="before")
    @classmethod
    def no_look_alikes(cls, data: Any):
        """Python treats True and 1.0 as equal to 1, so refuse them here."""
        if isinstance(data, dict):
            for name, value in data.items():
                if isinstance(value, (bool, float)):
                    raise ValueError(f"{name}: use one of the listed values")
        return data


class Step(BaseModel):
    """One lookup or sum, so that a reader can repeat it by hand."""
    table: str
    using: dict[str, str]
    result: str


class Score(BaseModel):
    risk_level: str
    decision: str | None  # what the method says about this level
    steps: list[Step]


class Adjustment(BaseModel):
    rule: str
    field: str
    chosen: str
    used: str
    finding_ids: list[UUID]


class ContainmentAdjustment(BaseModel):
    rule: str
    field: str
    before: str
    used: str
    incident_ids: list[UUID]


class PatchEffect(BaseModel):
    """Findings that no longer count for residual risk, because a retest failed to repeat them."""
    rule: str
    finding_ids: list[UUID]
    open_finding_ids: list[UUID]  # still count, so residual risk stays raised


class Residual(Score):
    adjustments: list[ContainmentAdjustment]
    patch: PatchEffect | None


class MethodResult(Score):
    """The first fields are inherent risk."""
    adjustments: list[Adjustment]
    residual: Residual


def patch_effect(finding_ids: Sequence[UUID], patched: Sequence[UUID]) -> PatchEffect | None:
    if not patched:
        return None
    return PatchEffect(rule=ALL_RULES["verified_patch"]["id"], finding_ids=list(patched),
                       open_finding_ids=[item for item in finding_ids if item not in patched])


def scale(inputs: type[BaseModel], field: str) -> tuple:
    """The allowed values, lowest first."""
    return get_args(inputs.model_fields[field].annotation)


def _apply(inputs: MethodInputs, rule: dict) -> tuple[MethodInputs, list[tuple[str, str, str]]]:
    changed = []
    for change in rule["fields"]:
        field, order = change["field"], scale(type(inputs), change["field"])
        old = place = order.index(getattr(inputs, field))
        if "at_least" in change:
            place = max(old, order.index(change["at_least"]))
        elif "at_most" in change:
            place = min(old, order.index(change["at_most"]))
        elif "raise_by" in change:
            place = min(len(order) - 1, old + change["raise_by"])
        else:
            place = max(0, old - change["lower_by"])
        inputs = inputs.model_copy(update={field: order[place]})
        changed.append((field, str(order[old]), str(order[place])))
    return inputs, changed


def _after_evidence(rules: dict, inputs: MethodInputs, finding_ids: Sequence[UUID],
                    contained_incident_ids: Sequence[UUID], patch: PatchEffect | None):
    """The inputs of residual risk, and what containments lowered."""
    lowered = []
    if finding_ids and not (patch and not patch.open_finding_ids):
        inputs, _ = _apply(inputs, rules["verified_finding"])
    if contained_incident_ids:
        inputs, lowered = _apply(inputs, rules["executed_containment"])
    return inputs, lowered


def residual_inputs(rules: dict, inputs: MethodInputs, finding_ids: Sequence[UUID],
                    contained_incident_ids: Sequence[UUID],
                    patched_finding_ids: Sequence[UUID]) -> MethodInputs:
    return _after_evidence(rules, inputs, finding_ids, contained_incident_ids,
                           patch_effect(finding_ids, patched_finding_ids))[0]


def assess(rules: dict, inputs: MethodInputs, finding_ids: Sequence[UUID],
           contained_incident_ids: Sequence[UUID], patched_finding_ids: Sequence[UUID],
           inherent: Callable[[Any], Score], residual: Callable[[Any], Score] | None = None
           ) -> MethodResult:
    """Findings change both results. Containments and patches change the residual one only."""
    patch = patch_effect(finding_ids, patched_finding_ids)
    after, lowered = _after_evidence(rules, inputs, finding_ids, contained_incident_ids, patch)
    raised = []
    if finding_ids:
        inputs, raised = _apply(inputs, rules["verified_finding"])
    return MethodResult(
        **dict(inherent(inputs)),
        adjustments=[Adjustment(rule=rules["verified_finding"]["id"], field=field, chosen=old,
                                used=new, finding_ids=list(finding_ids))
                     for field, old, new in raised],
        residual=Residual(
            **dict((residual or inherent)(after)), patch=patch,
            adjustments=[ContainmentAdjustment(
                rule=rules["executed_containment"]["id"], field=field, before=old, used=new,
                incident_ids=list(contained_incident_ids)) for field, old, new in lowered]))
