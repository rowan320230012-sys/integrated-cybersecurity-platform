"""The lookup itself. The cells are compared with the PDF by scripts/verify_nist_tables.py."""
from itertools import product
from uuid import UUID

import pytest

from grc.risk.app.domain.methodologies.nist import CONFIG, Level, NistInputs, assess

ORDER = list(Level)
FIELDS = list(NistInputs.model_fields)


def score(*levels) -> int:
    return ORDER.index(assess(NistInputs(**dict(zip(FIELDS, levels, strict=True)))).risk_level)


@pytest.mark.parametrize("initiation, adverse, impact, likelihood, risk", [
    ("high", "moderate", "high", "moderate", "moderate"),
    ("moderate", "high", "very_high", "moderate", "high"),
    ("very_high", "very_low", "very_high", "low", "moderate"),   # row and column not swapped
    ("very_low", "very_high", "moderate", "low", "low"),
    ("very_high", "very_high", "very_low", "very_high", "very_low"),
    ("very_low", "very_low", "very_high", "very_low", "low"),
])
def test_examples_read_from_the_document(initiation, adverse, impact, likelihood, risk):
    result = assess(NistInputs(likelihood_of_initiation_or_occurrence=initiation,
                               likelihood_of_adverse_impact=adverse, impact=impact))
    assert (result.overall_likelihood.value, result.risk_level.value) == (likelihood, risk)
    assert [step.table for step in result.steps] == ["G-5", "I-2"]


def test_a_higher_input_never_lowers_the_risk():
    for levels in product(ORDER, repeat=3):  # all 125 combinations
        for position in range(3):
            step = ORDER.index(levels[position]) + 1
            if step < len(ORDER):
                raised = [*levels[:position], ORDER[step], *levels[position + 1:]]
                assert score(*raised) >= score(*levels)


def test_config_names_its_source():
    assert CONFIG["source_status"] == "official source"
    assert CONFIG["source"]["url"].startswith("https://nvlpubs.nist.gov/")
    assert CONFIG["levels"] == [level.value for level in ORDER]


def test_findings_never_lower_the_risk():
    for levels in product(ORDER, repeat=3):
        inputs = NistInputs(**dict(zip(FIELDS, levels, strict=True)))
        before, after = assess(inputs), assess(inputs, [UUID(int=1)])
        assert ORDER.index(after.risk_level) >= ORDER.index(before.risk_level)
        assert inputs == NistInputs(**dict(zip(FIELDS, levels, strict=True)))  # not modified


def test_containment_never_raises_the_risk_or_changes_inherent():
    for levels in product(ORDER, repeat=3):
        inputs = NistInputs(**dict(zip(FIELDS, levels, strict=True)))
        for findings in ([], [UUID(int=1)]):
            plain, contained = assess(inputs, findings), assess(inputs, findings, [UUID(int=2)])
            assert plain.residual.risk_level == plain.risk_level == contained.risk_level
            assert ORDER.index(contained.residual.risk_level) <= ORDER.index(plain.risk_level)
