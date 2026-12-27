"""Train, choose, test, save and load the model (SRS M06-02, M06-05).

Three separate sets, never mixed:
- training:   70% of the scenarios of seed 42. The forest sees only these.
- validation: the other 30%. Used to suggest a threshold.
- test:       new scenarios of seed 2027, half of them with Windows logins. Used once, for the final numbers.
"""
import hashlib
import json
import math
import os
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

import joblib
import sklearn
from sklearn.ensemble import RandomForestClassifier

from blue.anomaly.dataset import BENIGN, KINDS, MALICIOUS, SEED, Scenario, build_dataset, split_scenarios
from blue.anomaly.features import FEATURE_NAMES, FeatureRow, extract_features
from blue.anomaly.model import train
from blue.evaluation.metrics import Matrix
from blue.evaluation.testset import TEST_SEED, build_testset

STEPS = tuple(round(0.05 * n, 2) for n in range(1, 20))
MODEL_FILE, INFO_FILE = "model.joblib", "model.json"


@dataclass(frozen=True)
class Trained:
    model: RandomForestClassifier
    info: dict                     # what it was trained on and how well it did; also saved as JSON


def malicious_scores(model: RandomForestClassifier, rows: list[FeatureRow]) -> list[float]:
    """The anomaly score of every row, 0 to 1. It is a share of tree votes, not a probability."""
    if not rows:
        return []
    column = list(model.classes_).index(MALICIOUS)
    return [float(score) for score in model.predict_proba([row.vector() for row in rows])[:, column]]


def check_data(*parts: list[Scenario]) -> None:
    """Raise ValueError if the data cannot be used, or if a scenario is in two parts."""
    seen: set[str] = set()
    for part in parts:
        if {scenario.label for scenario in part} != {BENIGN, MALICIOUS}:
            raise ValueError("every part needs both Benign and Malicious scenarios")
        names = {scenario.scenario_id for scenario in part}
        if len(names) != len(part) or names & seen:
            raise ValueError("a scenario is used twice")
        seen |= names
        for scenario in part:
            for row in scenario.rows:
                vector = row.vector()
                if len(vector) != len(FEATURE_NAMES) or any(not math.isfinite(v) or v < 0 for v in vector):
                    raise ValueError(f"{scenario.scenario_id} has a feature that is not a number of at least 0")


def _measure(truth: list[bool], scores: list[float], threshold: float) -> dict:
    m = Matrix.of(zip(truth, (score >= threshold for score in scores)))
    return {"threshold": threshold, **asdict(m), "precision": m.precision, "recall": m.recall, "f1": m.f1,
            "accuracy": m.accuracy, "false_alarm_rate": m.false_alarm_rate}


def _evaluate(model, pairs: list[tuple[bool, FeatureRow]], threshold: float) -> dict:
    truth, scores = [t for t, _ in pairs], malicious_scores(model, [row for _, row in pairs])
    return {"rows": len(pairs), "malicious_rows": sum(truth), "at_threshold": _measure(truth, scores, threshold),
            "sweep": [_measure(truth, scores, step) for step in STEPS]}


def _pairs(scenarios: list[Scenario]) -> list[tuple[bool, FeatureRow]]:
    return [(s.label == MALICIOUS, row) for s in scenarios for row in s.rows]


def run(threshold: float = 0.5, per_kind: int = 30, test_per_kind: int = 20) -> Trained:
    """Train on the synthetic data and measure. The same arguments give the same numbers."""
    training, validation = split_scenarios(build_dataset(per_kind))
    # Kerberos and ARP stories are left out: they have no feature here, the rules look for them.
    tests = [Scenario(f"test-{case.case_id}", case.kind, case.label, tuple(extract_features(case.events)))
             for case in build_testset(test_per_kind) if case.kind in KINDS]
    check_data(training, validation, tests)
    model = train(training)
    checked = _evaluate(model, _pairs(validation), threshold)
    best = max(checked["sweep"], key=lambda step: (step["f1"] or 0, -abs(step["threshold"] - 0.5)))
    rows = _pairs(training)
    return Trained(model, {
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "algorithm": f"Random Forest, {len(model.estimators_)} trees, class_weight=balanced",
        "sklearn": sklearn.__version__, "features": list(FEATURE_NAMES), "provenance": "synthetic",
        "training": {"seed": SEED, "scenarios": len(training), "rows": len(rows),
                     "malicious_rows": sum(t for t, _ in rows)},
        "validation": {"seed": SEED, "scenarios": len(validation), **checked},
        "test": {"seed": TEST_SEED, "scenarios": len(tests), **_evaluate(model, _pairs(tests), threshold)},
        "suggested_threshold": best["threshold"],
        "feature_importance": {name: round(float(share), 4)
                               for name, share in zip(FEATURE_NAMES, model.feature_importances_)}})


def _hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(trained: Trained, folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    temporary = folder / f"{MODEL_FILE}.new"
    joblib.dump(trained.model, temporary, compress=3)
    info = {**trained.info, "sha256": _hash(temporary)}
    os.replace(temporary, folder / MODEL_FILE)
    (folder / INFO_FILE).write_text(json.dumps(info, indent=2), encoding="utf-8")


def load(folder: Path) -> Trained:
    """Raise ValueError if the files do not belong together or to this version of the code.

    Loading a joblib file can run code, so load only a model that you trained yourself. The hash finds damaged and
    mixed-up files. It does not stop someone who can change both files.
    """
    try:
        info = json.loads((folder / INFO_FILE).read_text(encoding="utf-8"))
        if info["sha256"] != _hash(folder / MODEL_FILE):
            raise ValueError("the model file was changed after training; train again")
        if info["features"] != list(FEATURE_NAMES) or info["sklearn"] != sklearn.__version__:
            raise ValueError("the model belongs to another version of the features or scikit-learn; train again")
    except (KeyError, TypeError, json.JSONDecodeError) as problem:
        raise ValueError("model.json is damaged; train again") from problem
    return Trained(joblib.load(folder / MODEL_FILE), info)
