"""M07: drivers, approval, protected assets, virtual patch, incidents and the command line. Synthetic data only."""
import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from blue import soc
from blue.response import Action, ActionKind, Responder, drivers, incidents, recommend
from blue.response.guard import refusal
from blue.response.web_filter import matching_rule
from blue.triage.detection import Detection
from shared.models.finding import Finding
from shared.models.incident import Explanation, Feature, Incident
from shared.services.asset_registry import load_assets

ROOT = Path(__file__).resolve().parents[2]
SAMPLES = ROOT / "blue" / "samples"
WINDOWS = ROOT / "blue" / "windows_collector" / "samples" / "synthetic_events.xml"
ID = {a.hostname: a.asset_id for a in load_assets().values()}
START = datetime(2026, 12, 1, 10, tzinfo=timezone.utc)
BLOCK, ISOLATE, DISABLE = ActionKind.BLOCK_IP, ActionKind.ISOLATE_HOST, ActionKind.DISABLE_USER


def detection(host="dev-wiki-01", confidence=0.95, src_ip="10.10.2.27"):
    return Detection("password_spraying", "rule+ml", "T1110.003", confidence,
                     Explanation(top_features=[Feature(name="x", contribution=1)], evidence=["line"], rationale="why"),
                     ID[host], START, START + timedelta(seconds=60), src_ip, ("s.hr",))


@pytest.fixture
def calls(monkeypatch):
    """Every driver only notes its call."""
    made = []
    for name, driver in drivers.DRIVERS.items():
        monkeypatch.setattr(driver, "run", lambda action, name=name: made.append((name, action)) or "ok", raising=False)
    return made


@pytest.fixture
def log(tmp_path):
    return tmp_path / "actions.jsonl"


# --- actions and drivers (M07-01) ---

@pytest.mark.parametrize("kind, target", [
    (BLOCK, "10.0.0.0/8"), (BLOCK, "10.10.2.27; reboot"), (BLOCK, "dc-01"), (ISOLATE, "a b"), (ISOLATE, "-f"),
    (DISABLE, "x' -Force"), (DISABLE, ""), (DISABLE, "*")])
def test_unsafe_targets_are_refused(kind, target):
    with pytest.raises(ValueError):
        Action(kind, target)


def test_every_driver_plans_the_same_intent():
    block, isolate = Action(BLOCK, "10.10.2.27"), Action(ISOLATE, "file-srv-01")
    for driver in drivers.DRIVERS.values():
        for action, address in ((block, "10.10.2.27"), (isolate, "10.10.1.30")):
            if action.kind in driver.kinds:
                assert address in str(driver.plan(action))
    assert drivers.DRIVERS["active_directory"].plan(Action(DISABLE, "PAYLAB\\s.hr")) == [
        ["Disable-ADAccount", "-Identity", "s.hr"]]


def test_vendor_drivers_cannot_run_and_iptables_needs_the_lab(monkeypatch):
    for driver in drivers.DRIVERS.values():
        action = Action(DISABLE, "s.hr") if DISABLE in driver.kinds else Action(BLOCK, "10.10.2.27")
        with pytest.raises(RuntimeError):
            driver.run(action)
    monkeypatch.setenv("BLUE_LAB_CONTAINER", "1")
    monkeypatch.setattr(drivers.Path, "exists", lambda self: False)
    with pytest.raises(RuntimeError, match="lab container"):
        drivers.DRIVERS["iptables"].run(Action(BLOCK, "10.10.2.27"))


# --- approval (M07-02) ---

@pytest.mark.parametrize("host, kind, target, confidence, status", [
    ("dev-wiki-01", BLOCK, "10.10.2.27", 0.90, "executed"),            # tier 4
    ("file-srv-01", BLOCK, "10.10.2.27", 0.95, "executed"),            # tier 3
    ("dev-wiki-01", BLOCK, "10.10.2.27", 0.89, "pending_approval"),    # not sure enough
    ("dev-wiki-01", ISOLATE, "dev-wiki-01", 1.0, "pending_approval"),  # high impact
    ("dev-wiki-01", DISABLE, "s.hr", 1.0, "pending_approval"),
    ("app-linux-01", BLOCK, "10.10.2.27", 1.0, "pending_approval"),    # tier 2
    ("web-portal-01", BLOCK, "10.10.2.27", 1.0, "pending_approval"),   # tier 1
    ("dev-wiki-01", BLOCK, "10.10.1.21", 1.0, "pending_approval")])    # the source is a tier 2 server
def test_who_may_decide(calls, log, host, kind, target, confidence, status):
    row = Responder(log, live=True).request(Action(kind, target), detection(host, confidence))
    assert row.status == status and len(calls) == (status == "executed") and row.decision


def test_approval_runs_once_and_needs_a_person(calls, log):
    responder = Responder(log, live=True)
    row = responder.request(Action(ISOLATE, "app-linux-01"), detection("app-linux-01"))
    with pytest.raises(ValueError, match="person"):
        responder.approve(row.request_id, "  ")
    done = Responder(log, live=True).approve(row.request_id, "SOC lead")    # also after a restart
    assert (done.status, done.approver, len(calls)) == ("executed", "SOC lead", 1)
    with pytest.raises(ValueError, match="already"):
        Responder(log, live=True).approve(row.request_id, "SOC lead")
    assert len(calls) == 1


def test_rejection_runs_nothing(calls, log):
    responder = Responder(log, live=True)
    row = responder.request(Action(BLOCK, "10.10.2.27"), detection("web-portal-01"))
    with pytest.raises(ValueError, match="reason"):
        responder.reject(row.request_id, "SOC lead", "")
    assert responder.reject(row.request_id, "SOC lead", "known scanner").status == "rejected" and not calls


def test_log_keeps_every_step_with_all_required_fields(calls, log):
    responder = Responder(log)
    row = responder.request(Action(BLOCK, "10.10.2.27"), detection("web-portal-01"))
    responder.approve(row.request_id, "SOC lead")
    first, second = map(json.loads, log.read_text(encoding="utf-8").splitlines())
    assert (first["status"], second["status"], second["approver"]) == ("pending_approval", "dry_run", "SOC lead")
    for name in ("kind", "target", "reason", "features", "confidence", "evidence", "at", "result"):
        assert name in second
    assert second["evidence"] and second["reason"] and not calls      # dry run is the default


def test_a_failing_driver_is_recorded(log):
    row = Responder(log, live=True).request(Action(BLOCK, "10.10.2.27"), detection())
    assert row.status == "failed" and "lab container" in row.result


# --- protected assets (M07-03) ---

@pytest.mark.parametrize("kind, target", [
    (ISOLATE, "dc-01"), (ISOLATE, "DC-01.paylab.test"), (ISOLATE, "10.10.1.10"), (BLOCK, "10.10.1.10"),
    (BLOCK, "::ffff:10.10.1.10"), (ISOLATE, "fw-edge-01"), (BLOCK, "10.10.0.1"), (ISOLATE, "siem-01"),
    (BLOCK, "10.10.3.5"), (BLOCK, "10.10.2.1"), (BLOCK, "127.0.0.1"), (BLOCK, "0.0.0.0"), (BLOCK, "10.10.2.255"),
    (DISABLE, "krbtgt"), (DISABLE, "PAYLAB\\Administrator"), (ISOLATE, "unknown-host")])
def test_protected_targets_are_never_touched(calls, log, kind, target):
    row = Responder(log, live=True).request(Action(kind, target), detection(confidence=1.0))
    assert row.status == "refused" and not calls
    with pytest.raises(ValueError, match="already"):
        Responder(log, live=True).approve(row.request_id, "CISO")


def test_approval_does_not_override_protection(calls, log, monkeypatch):
    """The target became protected while the request was waiting."""
    responder = Responder(log, live=True)
    row = responder.request(Action(BLOCK, "10.10.3.50"), detection("web-portal-01"))
    assert row.status == "pending_approval"
    monkeypatch.setenv("BLUE_PROTECTED_IPS", "10.10.3.50, 10.10.3.51")
    assert responder.approve(row.request_id, "CISO").status == "refused" and not calls


def test_wrong_protection_setting_stops_everything(monkeypatch):
    monkeypatch.setenv("BLUE_PROTECTED_IPS", "grc-server")
    with pytest.raises(ValueError):
        refusal(Action(BLOCK, "10.10.2.27"))


# --- incidents (M01-05) ---

def test_a_dry_run_is_not_reported_as_executed(calls, log):
    d = detection()
    dry = incidents.build(d, Responder(log).request(Action(BLOCK, d.src_ip), d))
    assert dry.containment.status.value == "pending_approval" and "dry run" in dry.containment.action
    assert dry.contained_at is None and dry.mttc_sec is None and dry.mttd_sec == 60
    live = incidents.build(d, Responder(log, live=True).request(Action(BLOCK, d.src_ip), d))
    assert live.containment.status.value == "executed" and live.contained_at and live.containment.approved_by
    assert live.incident_id == dry.incident_id == incidents.incident_id(d)
    assert incidents.incident_id(replace(d, src_ip="10.10.2.28")) != dry.incident_id


def test_no_block_is_recommended_without_a_known_source():
    assert recommend(replace(detection(), alert_type="arp_spoofing", src_ip=None)) == []


def test_sending(monkeypatch):
    codes = {"post": 201}
    patched = []

    def answer(code):
        return httpx.Response(code, request=httpx.Request("POST", "http://127.0.0.1"))
    monkeypatch.setattr(httpx, "post", lambda *a, **k: answer(codes["post"]))
    monkeypatch.setattr(httpx, "patch", lambda *a, **k: patched.append(k["json"]) or answer(200))
    incident = incidents.build(detection())
    assert incidents.send(incident, "http://127.0.0.1:8000", "k") == "created"
    codes["post"] = 200
    assert incidents.send(incident, "http://m01-api:8000", "k") == "duplicate"
    codes["post"] = 409
    assert incidents.send(incident, "http://localhost:8000", "k") == "updated" and "containment" in patched[0]
    with pytest.raises(ValueError, match="lab"):
        incidents.send(incident, "https://example.com", "k")


# --- virtual patch (M07-04). It needs a real connection to 127.0.0.1. ---

FINDING = ROOT / "fixtures" / "finding_sample.json"


@pytest.mark.parametrize("target, rule", [
    ("/search?q=red%20cup", None), ("/search?q=O%27Brien", None), ("/search?q=cats%20or%20dogs%20%3D%20pets", None),
    ("/search?q='%20OR%201%3D1--", "SQLI-1"), ("/search?q=%2527%2520or%2520%25271%2527%253D%25271", "SQLI-1")])
def test_filter_rule(target, rule):
    assert matching_rule(target) == rule


@pytest.mark.allow_loopback
def test_virtual_patch_before_and_after():
    outcome = soc.validate(Finding.model_validate_json(FINDING.read_text(encoding="utf-8")), "SOC lead")
    assert outcome.verified and "200, 3 products" in outcome.evidence[0] and "403" in outcome.evidence[2]
    i = outcome.incident
    assert i.first_event_at <= i.detected_at <= i.contained_at <= i.resolved_at
    assert min(i.mttd_sec, i.mttc_sec, i.mttr_sec) >= 0 and i.containment.approved_by == "SOC lead"


@pytest.mark.allow_loopback
def test_a_filter_that_does_not_work_is_not_reported_as_a_patch(monkeypatch):
    monkeypatch.setattr("blue.response.lab_shop.matching_rule", lambda target: None)
    outcome = soc.validate(Finding.model_validate_json(FINDING.read_text(encoding="utf-8")), "SOC lead")
    assert outcome.worked_before and not outcome.blocked_after and not outcome.verified and outcome.incident is None


@pytest.mark.parametrize("change, by", [({"cwe": "CWE-79"}, "x"), ({"poc": "curl http://example.com"}, "x"),
                                        ({"verified": False}, "x"), ({}, " ")])
def test_wrong_patch_requests_are_refused(change, by):
    data = json.loads(FINDING.read_text(encoding="utf-8")) | change
    with pytest.raises(ValueError):
        soc.validate(Finding.model_validate(data), by)


# --- the whole pipeline ---

def test_pipeline_from_logs_to_incident_files(tmp_path, capsys):
    command = ["run", "--auth", str(SAMPLES / "auth.log"), "--windows", str(WINDOWS), "--provenance", "synthetic",
               "--no-ml", "--out", str(tmp_path)]
    assert soc.main(command) == 0
    found = [Incident.model_validate_json(p.read_text(encoding="utf-8")) for p in (tmp_path / "incidents").iterdir()]
    assert {i.alert_type for i in found} == {"password_spraying", "kerberoasting"}
    assert len(list((tmp_path / "briefs").iterdir())) == len(found)
    before = (tmp_path / "actions.jsonl").read_text(encoding="utf-8")
    assert soc.main(command) == 0 and (tmp_path / "actions.jsonl").read_text(encoding="utf-8") == before   # idempotent
    row = json.loads(before.splitlines()[0])
    capsys.readouterr()
    assert soc.main(["list", "--out", str(tmp_path)]) == 0
    shown = capsys.readouterr().out
    assert all(part in shown for part in (row["reason"], row["features"][0], row["evidence"][0], "would run"))
    assert soc.main(["approve", row["request_id"], "--by", "SOC lead", "--out", str(tmp_path)]) == 0
    changed = json.loads((tmp_path / "incidents" / f"{row['incident_id']}.json").read_text(encoding="utf-8"))
    assert changed["containment"]["approved_by"] == "SOC lead" and "dry run" in changed["containment"]["action"]
    assert soc.main(["approve", row["request_id"], "--by", "SOC lead", "--out", str(tmp_path)]) == 2
    assert soc.main(["list", "--out", str(tmp_path)]) == 0


def test_run_id_is_only_attached_after_detection(tmp_path):
    """DEP-02: two run IDs give the same detections; the ID appears only in exercise_run_id."""
    results = []
    for number, run in enumerate(("3f1c2a9e-1111-4222-8333-abcdefabcdef", "9b7d5c3a-2222-4333-9444-0123456789ab")):
        path, out = tmp_path / f"{number}.log", tmp_path / str(number)
        path.write_text("".join(f"2026-12-01T10:00:0{n}Z app-linux-01 sshd[7]: Failed password for user{n} from "
                                f"10.10.2.27 port 5 ssh2: X-Exercise-Run-ID={run}\n" for n in range(4)),
                        encoding="utf-8")
        assert soc.main(["run", "--auth", str(path), "--provenance", "synthetic", "--no-ml",
                         "--out", str(out)]) == 0
        data = json.loads(next((out / "incidents").iterdir()).read_text(encoding="utf-8"))
        assert data.pop("exercise_run_id") == run and run not in str(data)
        results.append(data)
    assert results[0] == results[1]


def test_api_outage_keeps_the_incident(tmp_path, monkeypatch):
    def down(*args, **kwargs):
        raise httpx.ConnectError("off")
    monkeypatch.setattr(httpx, "post", down)
    assert soc.main(["run", "--auth", str(SAMPLES / "auth.log"), "--provenance", "synthetic", "--no-ml",
                     "--out", str(tmp_path), "--post", "http://127.0.0.1:8000"]) == 1
    assert list((tmp_path / "incidents").iterdir())
