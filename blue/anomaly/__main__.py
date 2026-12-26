"""python -m blue.anomaly: train on the synthetic dataset and show the result on unseen scenarios."""
from collections import Counter

from blue.anomaly.dataset import KINDS, build_dataset, split_scenarios
from blue.anomaly.model import predict, train

if __name__ == "__main__":
    training, testing = split_scenarios(build_dataset())
    model = train(training)
    right, total = Counter(), Counter()
    for scenario in testing:
        for prediction in predict(model, scenario.rows):
            total[scenario.kind] += 1
            right[scenario.kind] += prediction.label == scenario.label
    print("SYNTHETIC data only: this says nothing about real traffic.")
    print(f"trained on {len(training)} scenarios, tested on {len(testing)} others")
    for kind, (label, _) in KINDS.items():
        print(f"{label:9} {kind:18} {right[kind]:3} of {total[kind]:3} rows right")
