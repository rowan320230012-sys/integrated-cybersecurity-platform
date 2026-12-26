"""All events here and in samples/ are SYNTHETIC. No test needs Windows or the network."""
import json
import subprocess
import sys
from types import SimpleNamespace

import pytest

from blue.windows_collector import FIELDS, collect_file, collect_live, collect_text
from blue.windows_collector.__main__ import SAMPLE, main
from blue.windows_collector.inputs import host_assets
from blue.windows_collector.normalizer import SECURITY, SYSMON, WMI, normalize
from blue.windows_collector.parser import WindowsEvent, parse_event, split_events
from shared.tagging import extract_tags, strip_tags


def make(event_id, provider=SECURITY, time="2026-12-01T10:00:00Z", **data):
    return WindowsEvent(provider, event_id, time, "FILE-SRV-01.paylab.test", data, "<raw/>")


def hint(event_id, provider=SECURITY, **data):
    return normalize(make(event_id, provider, **data))["mitre_hint"]


@pytest.fixture
def sample():
    assets = host_assets()
    host_ips = {name: item["ip"] for name, item in assets.items()}
    host_ids = {name: item["asset_id"] for name, item in assets.items()}
    return collect_file(SAMPLE, host_ips, host_ids)


def with_id(result, event_id):
    return [e for e in result.events if parse_event(e["raw_log"]).event_id == event_id]


# --- the whole sample ---

def test_sample_is_collected_completely(sample):
    assert (len(sample.events), sample.skipped, sample.errors) == (18, 1, [])
    found = {parse_event(e["raw_log"]).event_id for e in sample.events}
    assert found == {4624, 4625, 4657, 4688, 4769, 13, 19, 20, 21, 5861}


def test_every_event_has_exactly_the_common_fields(sample):
    for event in sample.events:
        assert tuple(event) == FIELDS
        assert event["timestamp_utc"].endswith("Z") and event["host_id"] and event["raw_log"]


def test_synthetic_mark_stays_in_raw_log(sample):
    assert all("SYNTHETIC" in e["raw_log"] for e in sample.events)


def test_raw_log_is_unchanged(sample):
    text = SAMPLE.read_text(encoding="utf-8")
    assert all(e["raw_log"] in text for e in sample.events)


# --- one test per event type ---

def test_4624_logon(sample):
    network, desktop = with_id(sample, 4624)
    assert {k: network[k] for k in FIELDS[:-1]} == {
        "timestamp_utc": "2026-12-01T08:01:12.447190Z", "src_ip": "10.10.2.31", "dst_ip": "10.10.1.30",
        "host_id": "a1000000-0000-4000-8000-000000000009", "user": "s.hr", "process": None, "mitre_hint": None}
    assert (desktop["user"], desktop["mitre_hint"]) == ("s.admin", "T1021.001")


def test_4625_failed_logon(sample):
    events = with_id(sample, 4625)
    assert [e["user"] for e in events] == ["s.hr", "s.analyst", "s.unknown"]
    assert {(e["src_ip"], e["dst_ip"], e["mitre_hint"]) for e in events} == {("10.10.2.27", "10.10.1.10", "T1110")}


def test_4769_ticket(sample):
    normal, roast = with_id(sample, 4769)
    assert normal["mitre_hint"] is None
    assert (roast["user"], roast["src_ip"], roast["mitre_hint"]) == ("s.developer", "10.10.2.27", "T1558.003")


@pytest.mark.parametrize("change", [
    {"TicketEncryptionType": "0x12"}, {"ServiceName": "DC-01$"}, {"ServiceName": "krbtgt"},
    {"Status": "0x1b"}, {"TicketEncryptionType": "0xffffffff"}, {"TicketEncryptionType": ""}])
def test_4769_without_the_kerberoasting_pattern(change):
    roast = {"ServiceName": "svc.payments", "TicketEncryptionType": "0x17", "Status": "0x0"}
    assert hint(4769, **roast) == "T1558.003"
    assert hint(4769, **{**roast, **change}) is None


def test_4688_process(sample):
    normal, powershell, wmi, reg = with_id(sample, 4688)
    assert normal["process"] == r"C:\Windows\System32\svchost.exe" and normal["mitre_hint"] is None
    assert normal["user"] == "FILE-SRV-01$"  # no target account: the creator
    assert powershell["mitre_hint"] == "T1059.001"
    assert (wmi["user"], wmi["mitre_hint"]) == ("s.admin", "T1047")
    assert reg["mitre_hint"] == "T1547.001"


def test_4688_reading_a_run_key_is_not_persistence():
    key = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run"
    reg = r"C:\Windows\System32\reg.exe"
    assert hint(4688, NewProcessName=reg, CommandLine=f"reg add {key} /v x") == "T1547.001"
    assert hint(4688, NewProcessName=reg, CommandLine=f"reg query {key}") is None
    assert hint(4688, NewProcessName=reg) is None  # command line logging is off


def test_registry_persistence(sample):
    assert with_id(sample, 4657)[0]["mitre_hint"] == "T1547.001"
    run_key, normal = with_id(sample, 13)
    assert (run_key["user"], run_key["mitre_hint"]) == ("s.admin", "T1547.001")
    assert normal["mitre_hint"] is None


@pytest.mark.parametrize("path, technique", [
    (r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\RunOnce\x", "T1547.001"),
    (r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run\x", "T1547.001"),
    (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell", "T1547.004"),
    (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe\Debugger",
     "T1546.012"),
    (r"HKLM\System\CurrentControlSet\Services\lab\ImagePath", "T1543.003"),
    (r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU\a", None)])
def test_registry_paths(path, technique):
    assert hint(13, SYSMON, TargetObject=path) == technique


def test_deleting_is_not_persistence():
    key = r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
    assert hint(4657, ObjectName=key, ObjectValueName="x", OperationType="%%1905") == "T1547.001"
    assert hint(4657, ObjectName=key, ObjectValueName="x", OperationType="%%1906") is None
    assert hint(20, SYSMON, Operation="Deleted") is None


def test_wmi_persistence(sample):
    for event_id in (19, 20, 21, 5861):
        assert with_id(sample, event_id)[0]["mitre_hint"] == "T1546.003"
    assert parse_event(with_id(sample, 5861)[0]["raw_log"]).data["ESS"] == "LabFilter"


# --- normalization details ---

def test_same_event_id_of_another_provider_is_skipped():
    assert normalize(make(13, "Microsoft-Windows-Kernel-General")) is None
    assert normalize(make(4624, WMI)) is None


@pytest.mark.parametrize("logged, expected", [
    ("::ffff:10.10.2.27", "10.10.2.27"), ("fd00::5", "fd00::5"), ("-", None), ("", None), ("LOCAL", None)])
def test_addresses(logged, expected):
    assert normalize(make(4625, IpAddress=logged))["src_ip"] == expected


def test_dst_ip_is_not_guessed():
    remote = make(4625, IpAddress="10.10.2.27")
    assert normalize(remote)["dst_ip"] is None
    assert normalize(remote, {"file-srv-01": "10.10.1.30"})["dst_ip"] == "10.10.1.30"
    assert normalize(make(4688), {"file-srv-01": "10.10.1.30"})["dst_ip"] is None


def test_time_is_converted_to_utc():
    assert normalize(make(4625, time="2026-12-01T12:00:00+02:00"))["timestamp_utc"] == "2026-12-01T10:00:00Z"
    for bad in ("", "yesterday", "2026-12-01T12:00:00"):
        with pytest.raises(ValueError):
            normalize(make(4625, time=bad))


def test_exercise_tags_can_be_removed_and_do_not_change_the_hint(sample):
    """DEP-02: the caller runs strip_tags() before rules and ML; the collector itself ignores the tags."""
    raw = with_id(sample, 4688)[1]["raw_log"]
    tagged = raw.replace("-NoProfile", "-NoProfile X-Attack-Stage=recon")
    event = collect_text(tagged).events[0]
    assert extract_tags(event) == {"X-Attack-Stage": "recon"}
    assert extract_tags(strip_tags(event)) == {}
    assert event["mitre_hint"] == collect_text(raw).events[0]["mitre_hint"]


# --- damaged input and file formats ---

def test_damaged_events_do_not_stop_the_others():
    good = split_events(SAMPLE.read_text(encoding="utf-8"))[0]
    result = collect_text(good[:300] + good + "<Event><Data></Event>" + "<Event></Event>" + good)
    assert len(result.events) == 2 and len(result.errors) == 3


def test_dtd_is_refused():
    with pytest.raises(ValueError, match="DTD"):
        parse_event('<!DOCTYPE x [<!ENTITY a "b">]><Event/>')


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16", "utf-16-le"])
def test_file_encodings(tmp_path, encoding):
    path = tmp_path / "export.xml"
    path.write_bytes(SAMPLE.read_text(encoding="utf-8").encode(encoding))
    assert len(collect_file(path).events) == 18


# --- live collection (wevtutil is replaced by a fake) and command line ---

def test_live_collection(monkeypatch):
    calls = []

    def fake(command, **_):
        calls.append(command)
        if command[2] != "Security":
            return SimpleNamespace(returncode=15007, stdout=b"")  # that log does not exist
        event = split_events(SAMPLE.read_text(encoding="utf-8"))[0]
        return SimpleNamespace(returncode=0, stdout=event.encode("utf-16-le"))

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(subprocess, "run", fake)
    result = collect_live(max_events=5)
    assert len(result.events) == 1 and len(result.errors) == 2
    assert calls[0][:3] == ["wevtutil", "qe", "Security"] and "/c:5" in calls[0]
    assert "EventID=4769" in calls[0][3]
    with pytest.raises(ValueError):
        collect_live(max_events=0)


def test_live_needs_windows(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    with pytest.raises(RuntimeError, match="only on Windows"):
        collect_live()


def test_command_line(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["windows_collector"])
    assert main() == 0
    out, err = capsys.readouterr()
    assert len([json.loads(line) for line in out.splitlines()]) == 18
    assert "SYNTHETIC" in err
    monkeypatch.setattr(sys, "argv", ["windows_collector", "--file", "missing.xml"])
    assert main() == 1
