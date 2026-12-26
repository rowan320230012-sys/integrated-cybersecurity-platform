"""python -m blue.evaluation [--out FILE.md]: rules, model and both together on the labelled test set."""
import argparse
from pathlib import Path

from blue.anomaly.dataset import MALICIOUS, SEED, build_dataset, split_scenarios
from blue.anomaly.features import extract_features
from blue.anomaly.model import train
from blue.detection import Config, detect
from blue.evaluation.metrics import Matrix
from blue.evaluation.testset import TEST_SEED, Case, build_testset
from blue.triage.analyze import ML_THRESHOLD, _for_rules

SPRAY_STEPS, ML_STEPS = (2, 3, 4, 5, 6, 8, 10), (0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9)


def scores(model, cases: list[Case]) -> dict[str, float]:
    """The highest Malicious score of each case."""
    column = list(model.classes_).index(MALICIOUS)
    result = {}
    for case in cases:
        rows = [row.vector() for row in extract_features(case.events)]
        result[case.case_id] = float(model.predict_proba(rows)[:, column].max()) if rows else 0.0
    return result


def flagged_by_rules(cases: list[Case], config: Config) -> set[str]:
    return {c.case_id for c in cases if detect([_for_rules(e) for e in c.events], config).alerts}


def _cells(m: Matrix) -> str:
    numbers = (m.precision, m.recall, m.f1, m.accuracy, m.false_alarm_rate)
    return " | ".join([str(n) for n in (m.tp, m.tn, m.fp, m.fn)]
                      + ["n/a" if n is None else f"{n:.3f}" for n in numbers])


HEAD = "TP | TN | FP | FN | Precision | Recall | F1 | Accuracy | False alarms |"
LINE = "|---" * 10 + "|"


def report(cases: list[Case], model) -> str:
    truth = {c.case_id: c.label == MALICIOUS for c in cases}
    rules, ml = flagged_by_rules(cases, Config()), scores(model, cases)
    by_model = {i for i, score in ml.items() if score >= ML_THRESHOLD}

    def matrix(flagged: set[str], chosen: list[Case] = cases) -> Matrix:
        return Matrix.of((truth[c.case_id], c.case_id in flagged) for c in chosen)

    detectors = (("Rules", rules), ("Model", by_model), ("Rules or model", rules | by_model),
                 ("Rules and model", rules & by_model))
    lines = ["# Detector evaluation (M06-05)", "",
             "**SYNTHETIC data only. These numbers say nothing about real traffic.** The test scenarios are new, "
             "but they come from the same story generators as the training data, so the results are optimistic.", "",
             f"{len(cases)} scenarios, {sum(truth.values())} of them attacks. Training seed {SEED}, test seed "
             f"{TEST_SEED}. A scenario counts as flagged if anything in it raises an alert. "
             "To repeat: `python -m blue.evaluation`.", "",
             "## Detectors at the default settings", "", f"| Detector | {HEAD}", LINE]
    lines += [f"| {name} | {_cells(matrix(flagged))} |" for name, flagged in detectors]
    lines += ["", "## By operating system (rules or model)", "", f"| Logins from | {HEAD}", LINE]
    lines += [f"| {system} | {_cells(matrix(rules | by_model, [c for c in cases if c.system == system]))} |"
              for system in ("linux", "windows")]
    lines += ["", "## By story: scenarios flagged", "",
              "| Story | Label | Rules | Model | Either | Of |", "|---" * 6 + "|"]
    for kind in dict.fromkeys(c.kind for c in cases):
        group = [c for c in cases if c.kind == kind]
        counts = [sum(c.case_id in flagged for c in group) for flagged in (rules, by_model, rules | by_model)]
        lines.append(f"| {kind} | {group[0].label} | {' | '.join(map(str, counts))} | {len(group)} |")
    lines += ["", "## Trade-off: model threshold", "", f"| Threshold | {HEAD}", LINE]
    lines += [f"| {step} | {_cells(matrix({i for i, score in ml.items() if score >= step}))} |" for step in ML_STEPS]
    lines += ["", "## Trade-off: different users before the spraying rule fires (rules only)", "",
              f"| Users | {HEAD}", LINE]
    lines += [f"| {step} | {_cells(matrix(flagged_by_rules(cases, Config(spray_min_users=step))))} |"
              for step in SPRAY_STEPS]
    lines += ["", "A lower threshold finds more attacks and raises more false alarms. The defaults were chosen before "
              "this test and were not tuned on it."]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(prog="python -m blue.evaluation", description=__doc__)
    parser.add_argument("--out", type=Path, help="also write the report to this file")
    args = parser.parse_args()
    text = report(build_testset(), train(split_scenarios(build_dataset())[0]))
    print(text)
    if args.out:
        args.out.write_text(text, encoding="utf-8")
