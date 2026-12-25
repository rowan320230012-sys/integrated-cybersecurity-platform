"""Scoring based on EBIOS Risk Manager (M10-01): a position on ANSSI's example grid."""
from typing import Literal

from pydantic import Field

from grc.risk.app.domain.methodologies import common
from grc.risk.app.schemas.text import LongText, Name

CONFIG = common.load("ebios_rm")
RULES = common.ALL_RULES[CONFIG["id"]]


class Inputs(common.MethodInputs):
    feared_event: LongText = Field(description="Workshop 1: feared event")
    severity: Literal["G1", "G2", "G3", "G4"] = Field(
        description="Workshop 1: severity of the feared event")
    risk_origin: Name = Field(description="Workshop 2: risk origin (who attacks?)")
    target_objective: Name = Field(description="Workshop 2: target objective (what do they want?)")
    attack_path: LongText = Field(description="Workshop 3: attack path")
    likelihood: Literal["V1", "V2", "V3", "V4"] = Field(
        description="Workshop 4: likelihood of the operational scenario")


def _score(inputs: Inputs) -> common.Score:
    level = CONFIG["grid"][inputs.severity][CONFIG["likelihoods"].index(inputs.likelihood)]
    return common.Score(risk_level=level, decision=CONFIG["meaning"][level], steps=[
        common.Step(table="Risk grid", result=level, using={
            "severity": inputs.severity, "likelihood": inputs.likelihood})])


def assess(inputs, finding_ids=(), contained_incident_ids=(),
           patched_finding_ids=()) -> common.MethodResult:
    return common.assess(RULES, inputs, finding_ids, contained_incident_ids,
                         patched_finding_ids, _score)


def residual_inputs(inputs, *evidence) -> Inputs:
    return common.residual_inputs(RULES, inputs, *evidence)


def residual_level(inputs: Inputs) -> str:
    return _score(inputs).risk_level
