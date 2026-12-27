"""M06-03 explanations and M06-04 briefs. All data is synthetic."""
import json
from pathlib import Path

import httpx
import pytest

from blue.anomaly.dataset import build_dataset, split_scenarios
from blue.anomaly.explain import contributions
from blue.anomaly.model import train
from blue.collectors import collect
from blue.evaluation.testset import build_testset
from blue.schema import LogSource, Provenance
from blue.triage import analyze
from blue.triage.analyze import BOTH_AGREE, ONE_DETECTOR, rule_confidence
from blue.triage.brief import ollama, write_brief
from blue.triage.knowledge import related, techniques
from shared.models.incident import Explanation
from shared.services.asset_registry import load_assets

RUNS = ("3f1c2a9e-1111-4222-8333-abcdefabcdef", "9b7d5c3a-2222-4333-9444-0123456789ab")


@pytest.fixture(scope="module")
def split():
    return split_scenarios(build_dataset())


@pytest.fixture(scope="module")
def model(split):
    return train(split[0])


@pytest.fixture(scope="module")
def cases():
    return build_testset(per_kind=4)


@pytest.fixture(scope="module")
def found(cases, model):
    return {case.case_id: analyze(case.events, model)[0] for case in cases}


def test_contributions_add_up_to_the_score_of_the_model(split, model):
    column = list(model.classes_).index("Malicious")
    for row in (row for scenario in split[1][::9] for row in scenario.rows):
        base, moves = contributions(model, row)
        assert base + sum(moves.values()) == pytest.approx(model.predict_proba([row.vector()])[0][column])


def test_every_detection_is_explained_from_its_own_events(cases, found):
    seen = set()
    for case in cases:
        for d in found[case.case_id]:
            seen.add(d.detector)
            assert Explanation.model_validate(d.explanation.model_dump()) and d.next_steps
            assert d.explanation.rationale and d.first_event_at <= d.detected_at
            if d.detector == "ml":
                raws = [e.raw_log[:300] for e in case.events]
                lines = [x for x in d.explanation.evidence if not x.startswith("... and")]
                assert all(any(line.endswith(raw) for raw in raws) for line in lines)
                assert all(f.contribution > 0 for f in d.explanation.top_features)
    assert seen == {"rule", "ml", "rule+ml"}


def test_rule_explanation_names_value_and_threshold(found):
    d, = [d for d in found["kerberoasting-001"]]
    assert "threshold 1" in d.explanation.top_features[0].name and "the rule needs 1" in d.explanation.rationale


def test_only_two_detectors_together_reach_the_automatic_limit(found):
    assert rule_confidence(3, 3) == 0.80 and rule_confidence(500, 3) == ONE_DETECTOR < 0.90 <= BOTH_AGREE
    for d in (d for group in found.values() for d in group):
        assert d.confidence == BOTH_AGREE if d.detector == "rule+ml" else d.confidence <= ONE_DETECTOR


def test_rules_work_without_a_model(cases):
    case = next(c for c in cases if c.kind == "password_spraying")
    detections, notes = analyze(case.events)
    assert detections and {d.detector for d in detections} == {"rule"}
    assert any("arp_spoofing: not checked" in note for note in notes)


def test_arp_alert_belongs_to_the_victim_and_names_no_source():
    lines = [json.dumps({"timestamp": f"2026-12-01T10:00:{n:02d}+00:00", "event_type": "arp", "arp": {
        "opcode": "reply", "src_mac": f"02:00:00:00:00:0{n % 2}", "src_ip": "10.10.1.22", "dest_ip": "10.10.1.99"}})
        for n in range(4)]
    found, _ = analyze(collect(lines, LogSource.SURICATA, Provenance.SYNTHETIC).events)
    assert [d.alert_type for d in found] == ["arp_spoofing"] and found[0].src_ip is None
    assert load_assets()[found[0].asset_id].hostname == "db-linux-01"


# --- briefs ---

def one(found):
    return found["password_spraying-000"][0]


def test_template_brief_has_technique_asset_evidence_and_no_probability_claim(found):
    d = one(found)
    brief = write_brief(d)
    assert brief.written_by == "template" and brief.technique_ids[0] == d.mitre_technique
    assert set(brief.technique_ids) <= set(techniques())
    for part in (d.mitre_technique, "Tier", "Needed by", "not a measured probability", *d.explanation.evidence):
        assert part in brief.text


def test_retrieval_finds_the_right_note():
    assert related("random subdomains in DNS queries tunnelling")[0]["id"] == "T1071.004"
    assert related("service tickets RC4 offline")[0]["id"] == "T1558.003"
    assert related("zzzz") == []


@pytest.mark.parametrize("text", [
    "This is T1059.001 PowerShell, which was not detected by any of our rules or models.",
    "The attacker at 203.0.113.9 used password spraying against the company on that day.",
    "short"])
def test_invented_model_text_is_dropped(found, text):
    brief = write_brief(one(found), ask=lambda prompt: text)
    assert brief.written_by == "template" and brief.note and text not in brief.text


def test_model_may_only_reword_and_failure_falls_back(found):
    good = "Someone seems to be trying a few common passwords on many accounts of this server."
    assert good in write_brief(one(found), ask=lambda prompt: good).text

    def broken(prompt):
        raise httpx.ConnectError("off")
    assert write_brief(one(found), ask=broken).written_by == "template"


def test_only_a_local_model_is_allowed(monkeypatch):
    monkeypatch.setenv("OLLAMA_MODEL", "x")
    monkeypatch.setenv("OLLAMA_URL", "https://api.example.com")
    with pytest.raises(ValueError, match="local"):
        ollama("text")


def test_notes_are_complete():
    path = Path(__file__).resolve().parents[1] / "triage" / "attack_notes.json"
    for note in json.loads(path.read_text(encoding="utf-8"))["techniques"]:
        assert all(note[key] for key in ("id", "name", "tactic", "summary", "mitigations", "investigate"))
