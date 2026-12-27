"""M06-05: the metric formulas on hand-made numbers, and the labelled test set."""
import pytest

from blue.anomaly.dataset import SEED, build_dataset, split_scenarios
from blue.anomaly.model import train
from blue.evaluation.__main__ import report
from blue.evaluation.metrics import Matrix
from blue.evaluation.testset import TEST_SEED, build_testset
from blue.schema import LogSource, Provenance


def test_formulas():
    m = Matrix.of([(True, True)] * 6 + [(False, False)] * 8 + [(False, True)] * 2 + [(True, False)] * 4)
    assert (m.tp, m.tn, m.fp, m.fn) == (6, 8, 2, 4)
    assert (m.precision, m.recall, m.accuracy, m.false_alarm_rate) == (0.75, 0.6, 0.7, 0.2)
    assert m.f1 == pytest.approx(2 * 0.75 * 0.6 / 1.35)
    assert Matrix.of([(False, False)]).precision is None and Matrix.of([]).accuracy is None


def test_testset_is_labelled_mixed_and_reproducible():
    cases = build_testset(per_kind=2)
    assert TEST_SEED != SEED and cases == build_testset(per_kind=2)
    assert {c.label for c in cases} == {"Benign", "Malicious"} and {c.system for c in cases} == {"linux", "windows"}
    assert len({c.case_id for c in cases}) == len(cases)
    assert {e.provenance for c in cases for e in c.events} == {Provenance.SYNTHETIC}
    for case in cases:
        sources = {e.source for e in case.events}
        assert not {LogSource.AUTH, LogSource.WINDOWS} <= sources
        assert case.system == "windows" or LogSource.WINDOWS not in sources


def test_no_test_story_is_in_the_training_data():
    trained = {tuple(row.vector()) for s in build_dataset(5) for row in s.rows if s.kind == "dns_tunnel"}
    from blue.anomaly.features import extract_features
    tested = {tuple(r.vector()) for c in build_testset(5) if c.kind == "dns_tunnel" for r in extract_features(c.events)}
    assert tested and not trained & tested


def test_report_is_complete_and_repeatable():
    model, cases = train(split_scenarios(build_dataset(4))[0]), build_testset(per_kind=2)
    text = report(cases, model)
    assert text == report(cases, model)
    for part in ("SYNTHETIC", "Rules or model", "Precision", "model threshold", "spraying rule", "| windows |"):
        assert part in text
