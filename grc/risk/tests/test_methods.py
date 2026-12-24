"""The methods other than NIST. scripts/verify_method_tables.py compares the cells with the PDFs."""
from itertools import product
from uuid import UUID

import pytest
from pydantic import ValidationError

from grc.risk.app.config import RISK_ROOT
from grc.risk.app.domain.methodologies import METHODS, common, level_order

FINDING, INCIDENT = [UUID(int=1)], [UUID(int=2)]
TEXT = "Synthetic"
VALUES = {
    "octave_allegro": {
        "information_asset": TEXT, "container": "technical", "area_of_concern": TEXT,
        "consequence": TEXT, "reputation": "medium", "financial": "low", "productivity": "low",
        "safety_and_health": "low", "fines_and_legal": "high", "probability": "medium"},
    "cramm": {"asset_value": 9, "threat": "high", "vulnerability": "medium"},
    "mehari": {"cause": "voluntary_action", "criterion": "confidentiality",
               "impact_can_be_limited": "yes", "natural_exposure": 3, "intrinsic_impact": 3,
               "dissuasion": 1, "prevention": 3, "confinement": 2, "palliation": 1},
    "ebios_rm": {"feared_event": TEXT, "severity": "G2", "risk_origin": TEXT,
                 "target_objective": TEXT, "attack_path": TEXT, "likelihood": "V1"},
    "iso_27005": {"risk_source": TEXT, "event": TEXT, "consequence": "moderate",
                  "likelihood": "low"}}
OTHERS = list(VALUES)


def run(method, findings=(), incidents=(), **changed):
    module = METHODS[method]
    return module.assess(module.Inputs(**{**VALUES[method], **changed}), findings, incidents)


def levels(result) -> tuple[str, str]:
    return result.risk_level, result.residual.risk_level


def every_input(method):
    """Every combination of the inputs that change the level."""
    module = METHODS[method]
    names = [name for name in VALUES[method] if common.scale(module.Inputs, name)
             and name != "container"]
    for values in product(*(common.scale(module.Inputs, name) for name in names)):
        try:
            yield module.Inputs(**{**VALUES[method], **dict(zip(names, values, strict=True))})
        except ValidationError:  # MEHARI has no such cell
            continue


def test_the_srs_list_is_complete():
    assert set(METHODS) == {"nist_sp_800_30", *OTHERS}


def test_octave_example_printed_on_page_57():
    result = run("octave_allegro")
    assert [step.result for step in result.steps] == ["23", "pool_2"]
    assert result.steps[0].using["fines_and_legal"] == "rank 2 x 3 = 6"
    assert result.decision == "Mitigate or defer"


@pytest.mark.parametrize("value, probability, score, pool", [
    ("high", "high", "45", "pool_1"), ("high", "low", "45", "pool_3"),
    ("medium", "medium", "30", "pool_2"), ("low", "low", "15", "pool_4"),
    ("low", "high", "15", "pool_2")])
def test_octave_edges(value, probability, score, pool):
    areas = dict.fromkeys(["reputation", "financial", "productivity", "safety_and_health",
                           "fines_and_legal"], value)
    result = run("octave_allegro", probability=probability, **areas)
    assert [step.result for step in result.steps] == [score, pool]


@pytest.mark.parametrize("asset, threat, vulnerability, level", [
    (9, "high", "medium", 6),  # also the worked example of another paper (IJCSEA 2012, page 35)
    (1, "very_low", "low", 1), (10, "very_high", "high", 7), (1, "very_high", "high", 3),
    (10, "very_low", "low", 5), (5, "medium", "low", 3)])
def test_cramm_cells(asset, threat, vulnerability, level):
    result = run("cramm", asset_value=asset, threat=threat, vulnerability=vulnerability)
    assert result.risk_level == f"measure_of_risk_{level}"


def test_mehari_measures_lower_residual_risk_only():
    result = run("mehari")
    assert levels(result) == ("seriousness_3", "seriousness_3")
    assert [step.result for step in result.residual.steps] == ["2", "3", "seriousness_3"]
    better = run("mehari", prevention=4, confinement=4)
    assert levels(better) == ("seriousness_3", "seriousness_1")


@pytest.mark.parametrize("changed, likelihood, impact", [
    ({"natural_exposure": 4, "dissuasion": 3, "prevention": 2}, "3", "3"),
    ({"natural_exposure": 4, "dissuasion": 2, "prevention": 3}, "3", "3"),
    ({"cause": "error", "natural_exposure": 4, "prevention": 3}, "2", "3"),
    ({"criterion": "availability", "intrinsic_impact": 4, "confinement": 2,
      "palliation": 3}, "2", "2"),
    ({"criterion": "integrity", "intrinsic_impact": 4, "confinement": 4, "palliation": 4,
      "impact_can_be_limited": "no"}, "2", "4")])
def test_mehari_grids_are_read_the_right_way(changed, likelihood, impact):
    steps = run("mehari", **changed).residual.steps
    assert [step.result for step in steps[:2]] == [likelihood, impact]


@pytest.mark.parametrize("changed", [
    {"cause": "accident", "dissuasion": 2}, {"palliation": 2},
    {"criterion": "limitable", "impact_can_be_limited": "no"}])
def test_mehari_refuses_cells_that_do_not_exist(changed):
    with pytest.raises(ValidationError):
        run("mehari", **changed)


@pytest.mark.parametrize("severity, likelihood, level", [
    ("G4", "V1", "moderate"), ("G1", "V4", "moderate"),  # row and column not swapped
    ("G3", "V1", "low"), ("G1", "V3", "moderate"), ("G2", "V4", "high"), ("G3", "V3", "high")])
def test_ebios_grid(severity, likelihood, level):
    assert run("ebios_rm", severity=severity, likelihood=likelihood).risk_level == level


def test_iso_compares_the_level_with_the_criteria():
    assert run("iso_27005").steps[-1].result == "accept"
    result = run("iso_27005", likelihood="high", consequence="high")
    assert result.risk_level == "high" and result.steps[-1].result == "treat"


@pytest.mark.parametrize("method, before, after_finding, after_containment", [
    ("octave_allegro", "pool_2", "pool_2", "pool_2"),
    ("cramm", "measure_of_risk_6", "measure_of_risk_7", "measure_of_risk_6"),
    ("mehari", "seriousness_3", "seriousness_4", "seriousness_3"),
    ("ebios_rm", "low", "high", "moderate"),
    ("iso_27005", "low", "moderate", "moderate")])
def test_finding_and_containment(method, before, after_finding, after_containment):
    """A level can stay the same when the method's own table is coarse."""
    assert run(method).risk_level == before
    raised = run(method, FINDING)
    assert raised.risk_level == after_finding and raised.adjustments
    assert not raised.residual.adjustments
    contained = run(method, FINDING, INCIDENT)
    assert levels(contained) == (after_finding, after_containment)
    assert contained.residual.adjustments[0].incident_ids == INCIDENT


@pytest.mark.parametrize("method", OTHERS)
def test_evidence_only_moves_risk_in_the_right_direction(method):
    order = level_order(method).index
    module, seen = METHODS[method], set()
    for inputs in every_input(method):
        plain, proven = module.assess(inputs), module.assess(inputs, FINDING)
        both = module.assess(inputs, FINDING, INCIDENT)
        assert order(proven.risk_level) >= order(plain.risk_level)
        assert order(proven.residual.risk_level) >= order(plain.residual.risk_level)
        assert order(both.residual.risk_level) <= order(proven.residual.risk_level)
        assert both.risk_level == proven.risk_level  # a containment never changes inherent risk
        for result in (plain, proven, both):
            assert order(result.residual.risk_level) <= order(result.risk_level)
        seen.add(plain.risk_level)
    assert seen == set(level_order(method))  # every level can be reached


@pytest.mark.parametrize("method", list(METHODS))
def test_every_method_names_its_source(method):
    config = METHODS[method].CONFIG
    assert config["source_status"] and config["note"] and len(config["source"]["sha256"]) == 64
    if method != "nist_sp_800_30":
        assert config["limits"] and config["workflow"]
        css = (RISK_ROOT / "app/web/static/style.css").read_text(encoding="utf-8")
        assert all(f".{level}" in css for level in config["risk_levels"])


@pytest.mark.parametrize("value", [True, 1.0, "1", 0, 11, None])
def test_only_listed_numbers_are_accepted(value):
    with pytest.raises(ValidationError):
        run("cramm", asset_value=value)
