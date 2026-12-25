"""Scoring based on CRAMM (M10-01): one lookup with three inputs. Secondary source."""
from typing import Literal

from pydantic import Field

from grc.risk.app.domain.methodologies import common

CONFIG = common.load("cramm")
RULES = common.ALL_RULES[CONFIG["id"]]


class Inputs(common.MethodInputs):
    asset_value: Literal[1, 2, 3, 4, 5, 6, 7, 8, 9, 10] = Field(
        description="Asset value, from 1 to 10 (worst reasonable case)")
    threat: Literal["very_low", "low", "medium", "high", "very_high"] = Field(
        description="Level of threat")
    vulnerability: Literal["low", "medium", "high"] = Field(description="Level of vulnerability")


def _score(inputs: Inputs) -> common.Score:
    column = (CONFIG["threats"].index(inputs.threat) * len(CONFIG["vulnerabilities"])
              + CONFIG["vulnerabilities"].index(inputs.vulnerability))
    level = f"measure_of_risk_{CONFIG['matrix'][inputs.asset_value - 1][column]}"
    return common.Score(risk_level=level, decision=CONFIG["meaning"].get(level), steps=[
        common.Step(table="CRAMM matrix", result=level, using={
            "asset_value": str(inputs.asset_value), "threat": inputs.threat,
            "vulnerability": inputs.vulnerability})])


def assess(inputs, finding_ids=(), contained_incident_ids=(),
           patched_finding_ids=()) -> common.MethodResult:
    return common.assess(RULES, inputs, finding_ids, contained_incident_ids,
                         patched_finding_ids, _score)


def residual_inputs(inputs, *evidence) -> Inputs:
    return common.residual_inputs(RULES, inputs, *evidence)


def residual_level(inputs: Inputs) -> str:
    return _score(inputs).risk_level
