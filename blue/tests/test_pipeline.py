"""Training, validation and test sets, and the saved model. All data is synthetic."""
import json

import pytest

from blue.anomaly import pipeline
from blue.anomaly.dataset import BENIGN, MALICIOUS, Scenario, build_dataset, split_scenarios


@pytest.fixture(scope="module")
def trained():
    return pipeline.run(per_kind=8, test_per_kind=4)


def test_three_sets_and_honest_numbers(trained):
    info = trained.info
    assert (info["training"]["scenarios"], info["validation"]["scenarios"], info["test"]["scenarios"]) == (66, 22, 44)
    assert info["training"]["seed"] != info["test"]["seed"] and info["provenance"] == "synthetic"
    for part in ("validation", "test"):
        result = info[part]["at_threshold"]
        assert sum(result[n] for n in ("tp", "tn", "fp", "fn")) == info[part]["rows"]
        assert result["tp"] + result["fn"] == info[part]["malicious_rows"]
        assert result["precision"] == result["tp"] / (result["tp"] + result["fp"])
        assert result["recall"] == result["tp"] / (result["tp"] + result["fn"])
    best = max(step["f1"] or 0 for step in info["validation"]["sweep"])
    assert next(s for s in info["validation"]["sweep"] if s["threshold"] == info["suggested_threshold"])["f1"] == best


def test_a_scenario_cannot_be_in_two_sets_and_bad_numbers_are_refused():
    train, other = split_scenarios(build_dataset(3))
    pipeline.check_data(train, other)
    with pytest.raises(ValueError, match="used twice"):
        pipeline.check_data(train, other + train[:1])
    with pytest.raises(ValueError, match="both Benign and Malicious"):
        pipeline.check_data([s for s in train if s.label == BENIGN])
    row = train[0].rows[0]
    values = {**row.values, next(iter(row.values)): float("nan")}
    broken = type(row)(row.src_ip, row.window_start, row.provenance, values)
    with pytest.raises(ValueError, match="not a number"):
        pipeline.check_data([*train, Scenario("bad", "bad", MALICIOUS, (broken,))])


def test_saved_model_gives_the_same_scores(trained, tmp_path):
    pipeline.save(trained, tmp_path)
    again = pipeline.load(tmp_path)
    rows = [row for s in build_dataset(1) for row in s.rows]
    assert pipeline.malicious_scores(again.model, rows) == pipeline.malicious_scores(trained.model, rows)
    assert again.info["features"] == trained.info["features"] and pipeline.malicious_scores(again.model, []) == []


@pytest.mark.parametrize("change, reason", [
    ({"sha256": "0"}, "changed after training"), ({"features": ["user"]}, "another version"),
    ({"sklearn": "0.1"}, "another version")])
def test_a_model_that_does_not_fit_is_not_loaded(trained, tmp_path, change, reason):
    pipeline.save(trained, tmp_path)
    info = tmp_path / pipeline.INFO_FILE
    info.write_text(json.dumps(json.loads(info.read_text("utf-8")) | change), "utf-8")
    with pytest.raises(ValueError, match=reason):
        pipeline.load(tmp_path)
    info.write_text("{", "utf-8")
    with pytest.raises(ValueError, match="damaged"):
        pipeline.load(tmp_path)
