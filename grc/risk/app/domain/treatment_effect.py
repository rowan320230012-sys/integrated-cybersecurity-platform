"""Expected residual risk after safeguards (M11-02). Calculation only, no database.

A person estimates the inputs after a safeguard; the method's own table gives the level.
"""
from collections.abc import Iterable, Mapping
from enum import Enum
from typing import get_args

from pydantic import BaseModel

from grc.risk.app.domain.methodologies import METHODS
from grc.risk.app.domain.methodologies.common import load

RULES = load("treatment_effects")
Value = str | int


def fields(method_id: str) -> dict[str, bool]:
    """The inputs that a safeguard may change. True: a higher value is better."""
    rule = RULES["methods"][method_id]
    return {**dict.fromkeys(rule["lower_is_better"], False),
            **dict.fromkeys(rule["higher_is_better"], True)}


def values(method_id: str, field: str) -> list:
    """The allowed values of one input, lowest first."""
    kind = METHODS[method_id].Inputs.model_fields[field].annotation
    return list(kind) if isinstance(kind, type) and issubclass(kind, Enum) else list(
        get_args(kind))


def treat(method_id: str, inputs: BaseModel, changes: Iterable[Mapping[str, Value]]) -> BaseModel:
    """Each input gets its best value. A safeguard never makes an input worse."""
    better = fields(method_id)
    for change in changes:
        for field, value in change.items():
            order = values(method_id, field)
            places = order.index(getattr(inputs, field)), order.index(value)
            place = max(places) if better[field] else min(places)
            inputs = inputs.model_copy(update={field: order[place]})
    return inputs


def check(method_id: str, inputs: BaseModel, change: Mapping[str, Value]) -> None:
    """ValueError if the method has no such input, value or combination."""
    if not change:
        raise ValueError("name at least one input that the safeguard changes")
    for field, value in change.items():
        if field not in fields(method_id):
            raise ValueError(f"{field}: a safeguard cannot change this input of {method_id}")
        # 1, True and 1.0 are equal in Python, so the type is compared too.
        if not any(value == allowed and isinstance(value, int) == isinstance(allowed, int)
                   and not isinstance(value, bool) for allowed in values(method_id, field)):
            raise ValueError(f"{field}: {value} is not one of the listed values")
    METHODS[method_id].Inputs.model_validate(treat(method_id, inputs, [change]).model_dump())


def residual_level(method_id: str, inputs: BaseModel, evidence: tuple,
                   changes: Iterable[Mapping[str, Value]] = ()) -> str:
    """Residual level with today's evidence and these safeguards in place."""
    method = METHODS[method_id]
    now = method.residual_inputs(inputs, *evidence)
    return method.residual_level(treat(method_id, now, changes))
