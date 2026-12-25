"""Scoring based on OCTAVE Allegro (M10-01): ranked impact areas, then a pool."""
from typing import Literal

from pydantic import Field

from grc.risk.app.domain.methodologies import common
from grc.risk.app.schemas.text import LongText, Name

CONFIG = common.load("octave_allegro")
RULES = common.ALL_RULES[CONFIG["id"]]
Value = Literal["low", "medium", "high"]


class Inputs(common.MethodInputs):
    information_asset: Name = Field(description="Information asset (the data, not the server)")
    container: Literal["technical", "physical", "people"] = Field(
        description="Container where it is stored, moved or processed")
    area_of_concern: LongText = Field(description="Area of concern: what could happen?")
    consequence: LongText = Field(description="Consequence for the company")
    reputation: Value = Field(description="Impact on reputation and customer confidence")
    financial: Value = Field(description="Financial impact")
    productivity: Value = Field(description="Impact on productivity")
    safety_and_health: Value = Field(description="Impact on safety and health")
    fines_and_legal: Value = Field(description="Fines and legal penalties")
    probability: Value = Field(description="Probability")


def _score(inputs: Inputs) -> common.Score:
    parts, total = {}, 0
    for area, rank in CONFIG["impact_area_ranks"].items():
        value = CONFIG["impact_values"][getattr(inputs, area)]
        parts[area] = f"rank {rank} x {value} = {rank * value}"
        total += rank * value
    [column] = [place for place, (low, high) in enumerate(CONFIG["score_bands"])
                if low <= total <= high]
    pool = CONFIG["relative_risk_matrix"][inputs.probability][column]
    low, high = CONFIG["score_bands"][column]
    return common.Score(risk_level=pool, decision=CONFIG["meaning"][pool], steps=[
        common.Step(table="Relative risk score", using=parts, result=str(total)),
        common.Step(table="Relative Risk Matrix", result=pool,
                    using={"score": f"{total} (band {low} to {high})",
                           "probability": inputs.probability})])


def assess(inputs, finding_ids=(), contained_incident_ids=(),
           patched_finding_ids=()) -> common.MethodResult:
    return common.assess(RULES, inputs, finding_ids, contained_incident_ids,
                         patched_finding_ids, _score)


def residual_inputs(inputs, *evidence) -> Inputs:
    return common.residual_inputs(RULES, inputs, *evidence)


def residual_level(inputs: Inputs) -> str:
    return _score(inputs).risk_level
