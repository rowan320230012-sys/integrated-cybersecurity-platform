"""Why the Random Forest gave its score, without another library (SRS M06-03).

Every tree starts at the average of its training data and moves at each split. The move belongs to the feature
of that split. Averaged over the trees, the start plus all moves is exactly the forest's score, so nothing is
hidden. SHAP shares interactions between features more evenly; this method credits the feature that was split on.
"""
from sklearn.ensemble import RandomForestClassifier

from blue.anomaly.dataset import MALICIOUS
from blue.anomaly.features import FEATURE_NAMES, FeatureRow


def contributions(model: RandomForestClassifier, row: FeatureRow) -> tuple[float, dict[str, float]]:
    """(average score, change per feature). Together they add up to the Malicious score."""
    column = list(model.classes_).index(MALICIOUS)
    vector = row.vector()
    base, moves = 0.0, dict.fromkeys(FEATURE_NAMES, 0.0)
    for estimator in model.estimators_:
        tree, node = estimator.tree_, 0
        shares = tree.value[:, 0, :]
        shares = shares[:, column] / shares.sum(axis=1)
        base += shares[0]
        while tree.children_left[node] != -1:
            feature = tree.feature[node]
            # Trees compare 32-bit numbers; the thresholds lie between training values.
            left = vector[feature] <= tree.threshold[node]
            child = tree.children_left[node] if left else tree.children_right[node]
            moves[FEATURE_NAMES[feature]] += shares[child] - shares[node]
            node = child
    count = len(model.estimators_)
    return float(base / count), {name: float(move / count) for name, move in moves.items()}
