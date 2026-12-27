"""Random Forest that calls a feature row Benign or Malicious (SRS M06-02).

The model sees only FeatureRow.vector(): the 14 numbers, never an address, a time or a scenario name.
"""
from collections.abc import Iterable
from dataclasses import dataclass

from sklearn.ensemble import RandomForestClassifier

from blue.anomaly.dataset import SEED, Scenario
from blue.anomaly.features import FeatureRow


@dataclass(frozen=True)
class Prediction:
    label: str                     # "Benign" or "Malicious"
    confidence: float              # the forest's score for that label, 0.5 to 1; not a measured probability


def train(scenarios: Iterable[Scenario], seed: int = SEED) -> RandomForestClassifier:
    pairs = [(row.vector(), scenario.label) for scenario in scenarios for row in scenario.rows]
    if len({label for _, label in pairs}) < 2:
        raise ValueError("training needs both Benign and Malicious scenarios")
    model = RandomForestClassifier(n_estimators=200, min_samples_leaf=2, class_weight="balanced", random_state=seed)
    return model.fit([vector for vector, _ in pairs], [label for _, label in pairs])


def predict(model: RandomForestClassifier, rows: Iterable[FeatureRow]) -> list[Prediction]:
    """One prediction for every row, in the same order."""
    vectors = [row.vector() for row in rows]
    if not vectors:
        return []
    return [Prediction(str(model.classes_[scores.argmax()]), float(scores.max()))
            for scores in model.predict_proba(vectors)]
