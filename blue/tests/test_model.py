"""The M06-02 dataset and Random Forest. All data is synthetic, so no test claims real accuracy."""
import json
import os
import subprocess
import sys

import pytest

from blue.anomaly import FEATURE_NAMES
from blue.anomaly.dataset import (BENIGN, KINDS, MALICIOUS, build_dataset, rows_from_lines, scenario_lines,
                                  split_scenarios)
from blue.anomaly.model import Prediction, predict, train
from blue.schema import LogSource, Provenance

RUNS = ("3f1c2a9e-1111-4222-8333-abcdefabcdef", "9b7d5c3a-2222-4333-9444-0123456789ab")
ATTACKS = {"dns_tunnel", "password_guessing", "password_spraying", "lateral_movement"}


@pytest.fixture(scope="module")
def dataset():
    return build_dataset()


@pytest.fixture(scope="module")
def parts(dataset):
    return split_scenarios(dataset)


@pytest.fixture(scope="module")
def model(parts):
    return train(parts[0])


def vectors(scenarios):
    return [row.vector() for scenario in scenarios for row in scenario.rows]


def test_labels(dataset):
    assert {s.kind for s in dataset if s.label == MALICIOUS} == ATTACKS
    assert {s.kind for s in dataset if s.label == BENIGN} == set(KINDS) - ATTACKS
    assert len({s.scenario_id for s in dataset}) == len(dataset) == 30 * len(KINDS)
    assert all(s.rows for s in dataset)
    assert {row.provenance for s in dataset for row in s.rows} == {Provenance.SYNTHETIC}


@pytest.mark.parametrize("attack, lookalike, names", [
    ("dns_tunnel", "cdn_lookups", ["dns_entropy_max", "dns_subdomain_length_max", "dns_subdomains_per_domain_max"]),
    ("password_guessing", "forgotten_password", ["lat_auth_failures", "auth_failure_burst"]),
    ("password_guessing", "broken_job", ["lat_auth_failures", "auth_failure_burst"]),
    ("password_spraying", "shared_gateway", ["lat_users", "lat_auth_failures"]),
    ("lateral_movement", "admin_maintenance", ["lat_login_targets", "lat_new_targets", "lat_source_was_target"]),
    ("lateral_movement", "monitoring", ["lat_targets", "lat_blocked_connections"])])
def test_lookalikes_overlap_with_the_attack(dataset, attack, lookalike, names):
    """The listed numbers alone do not separate them, so they are no trivial shortcut."""
    def values(kind, name):
        return [row.values[name] for s in dataset if s.kind == kind for row in s.rows]
    for name in names:
        assert max(values(lookalike, name)) > min(values(attack, name)), name
        assert max(values(lookalike, name)) > 0, name


def test_split_keeps_scenarios_whole(dataset, parts):
    training, testing = parts
    train_ids, test_ids = ({s.scenario_id for s in part} for part in parts)
    assert not train_ids & test_ids and train_ids | test_ids == {s.scenario_id for s in dataset}
    assert (len(training), len(testing)) == (21 * len(KINDS), 9 * len(KINDS))
    assert {s.kind for s in training} == {s.kind for s in testing} == set(KINDS)


def test_split_refuses_impossible_requests(dataset):
    with pytest.raises(ValueError, match="between"):
        split_scenarios(dataset, test_share=1)
    with pytest.raises(ValueError, match="at least 2"):
        split_scenarios(dataset[:1])


def test_same_seed_gives_the_same_data_split_and_model(dataset, parts, model):
    again = build_dataset()
    assert again == dataset and split_scenarios(again) == parts
    assert model.predict_proba(vectors(parts[1])).tolist() == train(parts[0]).predict_proba(vectors(parts[1])).tolist()
    assert build_dataset(per_kind=2, seed=7) != build_dataset(per_kind=2)


def test_a_new_python_process_gives_the_same_result():
    """Python orders sets of text differently in every process."""
    code = ("from blue.anomaly.dataset import *; from blue.anomaly.model import *\n"
            "a, b = split_scenarios(build_dataset(3)); rows = [r for s in b for r in s.rows]\n"
            "print(predict(train(a), rows), [r.vector() for r in rows])")
    outputs = {subprocess.run([sys.executable, "-c", code], env=os.environ | {"PYTHONHASHSEED": number},
                              capture_output=True, text=True, check=True).stdout for number in ("1", "2")}
    assert len(outputs) == 1 and "Prediction" in outputs.pop()


def test_prediction_interface(model, parts):
    rows = [row for scenario in parts[1] for row in scenario.rows]
    predictions = predict(model, rows)
    assert len(predictions) == len(rows) and predict(model, []) == []
    for prediction in predictions:
        assert isinstance(prediction, Prediction) and prediction.label in (BENIGN, MALICIOUS)
        assert type(prediction.confidence) is float and 0.5 <= prediction.confidence <= 1
    assert [p.label for p in predictions] == list(model.predict([row.vector() for row in rows]))


def test_clear_cases_from_unseen_scenarios(model):
    """A plumbing check, not an accuracy claim: ordinary work and a strong attack."""
    def labels(kind, choose):
        rows = [row for number in range(100, 105) for row in rows_from_lines(scenario_lines(kind, number))]
        return predict(model, [max(rows, key=choose)])[0].label
    assert labels("office_work", lambda row: row.values["dns_unique_names"]) == BENIGN
    assert labels("dns_tunnel", lambda row: row.values["dns_subdomains_per_domain_max"]) == MALICIOUS
    assert labels("password_guessing", lambda row: row.values["auth_failure_burst"]) == MALICIOUS


def test_model_gets_only_the_14_numbers(model, parts):
    assert model.n_features_in_ == len(FEATURE_NAMES) == 14
    row = parts[1][0].rows[0]
    moved = type(row)("10.9.9.9", row.window_start.replace(year=2030), Provenance.LAB, row.values)
    assert predict(model, [moved]) == predict(model, [row])


def test_training_needs_both_labels(parts):
    with pytest.raises(ValueError, match="both"):
        train([s for s in parts[0] if s.label == BENIGN])


@pytest.mark.parametrize("kind", KINDS)
def test_run_ids_change_nothing(model, kind):
    """DEP-02: the same story with no tag, one run ID and another one."""
    def tagged(run_id):
        lines = []
        for source, text in scenario_lines(kind, 0):
            if source is LogSource.SURICATA:
                text = json.dumps(json.loads(text) | {"X-Exercise-Run-ID": run_id, "attack_stage": "recon"})
            elif source is LogSource.AUTH:
                text += f": X-Exercise-Run-ID={run_id}"
            else:
                text += f" X-Exercise-Run-ID={run_id}"
            lines.append((source, text))
        assert run_id in str(lines)
        return rows_from_lines(lines)
    clean, first, second = rows_from_lines(scenario_lines(kind, 0)), *map(tagged, RUNS)
    assert clean == first == second
    assert predict(model, clean) == predict(model, first) == predict(model, second)
