"""Scoring based on MEHARI 2010 (M10-01).

Inherent risk ignores every security measure. Residual risk applies the four reduction
factors first, so it can be lower than inherent risk even without a containment.
"""
from typing import Literal

from pydantic import Field, model_validator

from grc.risk.app.domain.methodologies import common

CONFIG = common.load("mehari")
RULES = common.ALL_RULES[CONFIG["id"]]
Four = Literal[1, 2, 3, 4]


class Inputs(common.MethodInputs):
    cause: Literal["accident", "error", "voluntary_action"] = Field(
        description="Cause of the scenario")
    criterion: Literal["availability", "integrity", "confidentiality", "limitable"] = Field(
        description="What is affected (limitable: integrity loss that only confinement can limit)")
    impact_can_be_limited: Literal["yes", "no"] = Field(
        description="Can confinement limit the impact? (no: MEHARI's 'non evolutionary' line)")
    natural_exposure: Four = Field(description="Natural exposure, as if no measure existed")
    intrinsic_impact: Four = Field(description="Intrinsic impact, as if no measure existed")
    dissuasion: Four = Field(description="Dissuasion now in place (1 unless voluntary action)")
    prevention: Four = Field(description="Prevention now in place")
    confinement: Four = Field(description="Confinement (protection) now in place")
    palliation: Four = Field(
        description="Palliation now in place (1 for confidentiality and limitable)")

    @model_validator(mode="after")
    def grid_has_this_cell(self):
        if self.cause != "voluntary_action" and self.dissuasion != 1:
            raise ValueError("dissuasion must be 1 for an accident or an error")
        if self.criterion in ("confidentiality", "limitable") and self.palliation != 1:
            raise ValueError("palliation must be 1 for confidentiality and limitable scenarios")
        if self.criterion == "limitable" and self.impact_can_be_limited == "no":
            raise ValueError("a limitable scenario is one whose impact can be limited")
        return self


def _seriousness(impact: int, likelihood: int, before: list[common.Step]) -> common.Score:
    level = f"seriousness_{CONFIG['seriousness'][impact - 1][likelihood - 1]}"
    return common.Score(risk_level=level, decision=CONFIG["meaning"][level], steps=[
        *before, common.Step(table="Seriousness", result=level, using={
            "impact": str(impact), "likelihood": str(likelihood)})])


def _inherent(inputs: Inputs) -> common.Score:
    return _seriousness(inputs.intrinsic_impact, inputs.natural_exposure, [])


def _residual(inputs: Inputs) -> common.Score:
    likelihood = CONFIG["status_p"][inputs.cause][inputs.natural_exposure - 1][
        inputs.dissuasion - 1][inputs.prevention - 1]
    # The fifth line of each grid is for impacts that cannot be limited.
    line = inputs.confinement - 1 if inputs.impact_can_be_limited == "yes" else 4
    impact = CONFIG["status_i"][inputs.criterion][inputs.intrinsic_impact - 1][line][
        inputs.palliation - 1]
    return _seriousness(impact, likelihood, [
        common.Step(table="STATUS-P", result=str(likelihood), using={
            "cause": inputs.cause, "natural_exposure": str(inputs.natural_exposure),
            "dissuasion": str(inputs.dissuasion), "prevention": str(inputs.prevention)}),
        common.Step(table="STATUS-I", result=str(impact), using={
            "criterion": inputs.criterion, "intrinsic_impact": str(inputs.intrinsic_impact),
            "confinement": str(inputs.confinement) if line < 4 else "cannot be limited",
            "palliation": str(inputs.palliation)})])


def assess(inputs, finding_ids=(), contained_incident_ids=(),
           patched_finding_ids=()) -> common.MethodResult:
    return common.assess(RULES, inputs, finding_ids, contained_incident_ids,
                         patched_finding_ids, _inherent, _residual)


def residual_inputs(inputs, *evidence) -> Inputs:
    return common.residual_inputs(RULES, inputs, *evidence)


def residual_level(inputs: Inputs) -> str:
    return _residual(inputs).risk_level
