"""python -m blue.anomaly [--save FOLDER]: train on the synthetic dataset and show the result on unseen scenarios.

With --save the model, its settings and its validation and test results are written to FOLDER.
"""
import argparse
from collections import Counter
from pathlib import Path

from blue.anomaly.dataset import KINDS, build_dataset, split_scenarios
from blue.anomaly.model import predict, train
from blue.anomaly.pipeline import run, save

if __name__ == "__main__":
    parser = argparse.ArgumentParser(prog="python -m blue.anomaly", description=__doc__)
    parser.add_argument("--save", type=Path, metavar="FOLDER")
    folder = parser.parse_args().save
    if folder:
        trained = run()
        save(trained, folder)
        print("SYNTHETIC data only: this says nothing about real traffic.")
        for part in ("validation", "test"):
            print(part, {k: round(v, 3) if isinstance(v, float) else v
                         for k, v in trained.info[part]["at_threshold"].items()})
        print(f"saved in {folder}; suggested threshold {trained.info['suggested_threshold']}")
        raise SystemExit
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
