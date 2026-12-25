"""Assessment that follows the ISO/IEC 27005 process (M10-01).

ISO gives a process, not a formula. The criteria are ours: NIST Table I-2 for the level,
and the acceptance limit in config/iso_27005.json for the evaluation step.
"""
from typing import Literal

from pydantic import Field

from grc.risk.app.domain.methodologies import common, nist
from grc.risk.app.schemas.text import LongText, Name

CONFIG = {**common.load("iso_27005"), "level_of_risk": nist.CONFIG["level_of_risk"]}
RULES = common.ALL_RULES[CONFIG["id"]]
Five = Literal["very_low", "low", "moderate", "high", "very_high"]


class Inputs(common.MethodInputs):
    risk_source: Name = Field(description="Identification: risk source")
    event: LongText = Field(description="Identification: event")
    consequence: Five = Field(description="Analysis: consequence")
    likelihood: Five = Field(description="Analysis: likelihood")


def _score(inputs: Inputs) -> common.Score:
    order = CONFIG["risk_levels"]
    level = CONFIG["level_of_risk"]["cells"][inputs.likelihood][order.index(inputs.consequence)]
    limit = CONFIG["acceptance_limit"]
    accepted = order.index(level) <= order.index(limit)
    return common.Score(risk_level=level, decision=CONFIG["meaning"][level], steps=[
        common.Step(table="Analysis (NIST Table I-2)", result=level, using={
            "likelihood": inputs.likelihood, "consequence": inputs.consequence}),
        common.Step(table="Evaluation", result="accept" if accepted else "treat", using={
            "level": level, "acceptance_limit": limit})])


def assess(inputs, finding_ids=(), contained_incident_ids=(),
           patched_finding_ids=()) -> common.MethodResult:
    return common.assess(RULES, inputs, finding_ids, contained_incident_ids,
                         patched_finding_ids, _score)


def residual_inputs(inputs, *evidence) -> Inputs:
    return common.residual_inputs(RULES, inputs, *evidence)


def residual_level(inputs: Inputs) -> str:
    return _score(inputs).risk_level
