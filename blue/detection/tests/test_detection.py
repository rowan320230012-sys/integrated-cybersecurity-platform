"""The three rules on SYNTHETIC events. Every event is made by the real collectors, none by hand."""
import json
from datetime import datetime, timedelta, timezone

import pytest

from blue.collectors import collect
from blue.detection import Config, detect
from blue.detection.__main__ import main
from blue.detection.config import load_config
from blue.schema import LogSource, Provenance
from blue.windows_collector import collect_file, collect_text
from blue.windows_collector.__main__ import SAMPLE
from blue.windows_collector.parser import parse_event, split_events

START = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
ATTACKER, OTHER = "10.10.2.27", "10.10.2.31"
REAL, FAKE = "02:00:00:00:00:01", "02:00:00:00:00:66"
RUN = "3f1c2a9e-1111-4222-8333-abcdefabcdef"
RAW = {parse_event(raw).event_id: raw for raw in split_events(SAMPLE.read_text(encoding="utf-8"))}


def stamp(seconds):
    return (START + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def windows(event_id, seconds, **data):
    """A sample Windows event with other values."""
    raw = RAW[event_id]
    old = parse_event(raw)
    for name, value in data.items():
        raw = raw.replace(f'Name="{name}">{old.data[name]}<', f'Name="{name}">{value}<')
    return collect_text(raw.replace(old.time_created, stamp(seconds))).events[0]


def ticket(seconds, service="svc.payments", encryption="0x17", user="s.developer", source=ATTACKER, status="0x0"):
    return windows(4769, seconds, ServiceName=service, TicketEncryptionType=encryption,
                   TargetUserName=f"{user}@PAYLAB.TEST", IpAddress=f"::ffff:{source}", Status=status)


def failure(seconds, user, source=ATTACKER):
    return windows(4625, seconds, TargetUserName=user, IpAddress=source)


def linux(source, *lines):
    result = collect(lines, source, Provenance.SYNTHETIC)
    assert not result.errors, result.errors
    return result.events


def ssh(seconds, user, source=ATTACKER, result="Failed"):
    return linux(LogSource.AUTH, f"{stamp(seconds)} app-linux-01 sshd[7]: {result} password for {user} "
                                 f"from {source} port 40001 ssh2")[0]


def arp(seconds, mac, address="10.10.1.1"):
    record = {"timestamp": stamp(seconds), "event_type": "arp",
              "arp": {"opcode": "reply", "src_mac": mac, "src_ip": address, "dest_ip": "10.10.1.21"}}
    return linux(LogSource.SURICATA, json.dumps(record))[0]


def rules(events, **settings):
    return [alert.rule for alert in detect(events, Config(**settings)).alerts]


# --- Kerberoasting ---

@pytest.mark.parametrize("encryption, name", [("0x17", "RC4-HMAC"), ("0x18", "RC4-HMAC-EXP"), ("0x3", "DES-CBC-MD5")])
def test_kerberoasting_alert_is_explained(encryption, name):
    event = ticket(0, encryption=encryption)
    alert, = detect([event]).alerts
    assert (alert.rule, alert.mitre_technique, alert.count) == ("kerberoasting", "T1558.003", 1)
    assert alert.matched_events == [event]
    assert "s.developer" in alert.reason and "svc.payments" in alert.reason and "RC4/DES" in alert.reason
    assert name in alert.evidence[0] and ATTACKER in alert.evidence[0]


@pytest.mark.parametrize("change", [
    {"encryption": "0x12"}, {"encryption": "0x11"}, {"service": "FILE-SRV-01$"}, {"service": "krbtgt"},
    {"status": "0x1b"}])
def test_normal_tickets_do_not_alert(change):
    report = detect([ticket(0, **change)])
    assert not report.alerts and report.checked["kerberoasting"] == 1


def test_kerberoasting_threshold_counts_different_services_of_one_account():
    same = [ticket(n, "svc.payments") for n in range(5)]
    assert rules(same, kerberoast_min_services=3) == []
    different = [ticket(n, f"svc.{n}") for n in range(3)]
    assert rules(different, kerberoast_min_services=3) == ["kerberoasting"]
    users = [ticket(n, f"svc.{n}", user=f"user{n}") for n in range(3)]
    assert rules(users, kerberoast_min_services=3) == []


def test_known_old_service_can_be_ignored():
    assert rules([ticket(0, "SVC.Old")], kerberoast_ignore_services=("svc.OLD",)) == []


# --- password spraying ---

def test_password_spraying_alert_is_explained():
    events = [failure(n * 60, user) for n, user in enumerate(["s.hr", "s.analyst", "s.developer"])]
    alert, = detect(events).alerts
    assert (alert.rule, alert.mitre_technique, alert.count, alert.threshold) == ("password_spraying", "T1110.003", 3, 3)
    assert (alert.first_event_at, alert.last_event_at) == (stamp(0), stamp(120))
    assert alert.matched_events == events and len(alert.evidence) == 3
    assert all(user in alert.reason for user in ("s.hr", "s.analyst", "s.developer", ATTACKER))


def test_spraying_is_correlated_across_windows_and_linux_in_any_order():
    events = [ssh(60, "s.linux"), failure(30, "s.hr"), ssh(0, "root")]
    alert, = detect(events).alerts
    assert alert.first_event_at == stamp(0) and alert.provenance == ["synthetic", "unknown"]
    assert [e["user"] for e in alert.matched_events] == ["root", "s.hr", "s.linux"]


@pytest.mark.parametrize("events", [
    [failure(n, "s.hr") for n in range(20)],                                     # one forgotten password
    [failure(0, "s.hr"), failure(1, "S.HR"), failure(2, "s.hr@paylab.test")],    # one person, three spellings
    [failure(n, f"user{n}", f"10.10.2.{n + 1}") for n in range(5)],              # everybody from their own computer
    [ssh(n, f"user{n}", result="Accepted") for n in range(5)],                   # successful logons
    [failure(0, "a"), failure(200, "b"), failure(400, "c")],                     # too slow for the window
    [failure(0, "a"), failure(1, "b")]])                                         # below the threshold
def test_normal_logon_failures_do_not_alert(events):
    assert rules(events) == []


def test_loopback_failures_of_different_hosts_are_not_one_source():
    events = [linux(LogSource.AUTH, f"{stamp(n)} host-{n} sshd[7]: Failed password for user{n} from 127.0.0.1 "
                                    "port 5 ssh2")[0] for n in range(3)]
    assert rules(events) == []


def test_spraying_settings():
    events = [failure(n * 200, f"user{n}") for n in range(3)]
    assert rules(events, spray_window_sec=400) == ["password_spraying"]
    assert rules(events, spray_window_sec=399) == []
    assert rules(events, spray_window_sec=400, spray_min_users=4) == []
    assert rules(events, spray_window_sec=400, spray_ignore_sources=(ATTACKER,)) == []


def test_a_long_attack_is_one_alert_and_a_new_one_is_another():
    long = [failure(n * 100, f"user{n}") for n in range(10)]
    later = [failure(9000 + n, f"user{n}") for n in range(3)]
    first, second = detect(long + later).alerts
    assert (first.count, len(first.matched_events)) == (10, 10) and second.first_event_at == stamp(9000)


def test_two_sources_give_two_alerts():
    events = [failure(n, f"user{n}", source) for n in range(3) for source in (ATTACKER, OTHER)]
    assert rules(events) == ["password_spraying"] * 2


# --- ARP spoofing ---

def test_arp_spoofing_alert_is_explained():
    events = [arp(0, REAL), arp(10, FAKE), arp(20, REAL)]
    alert, = detect(events).alerts
    assert (alert.rule, alert.mitre_technique, alert.count) == ("arp_spoofing", "T1557.002", 2)
    assert len(alert.matched_events) == 3 and "10.10.1.1" in alert.reason
    assert alert.evidence == [f"{stamp(10)} 10.10.1.1 moved from {REAL} to {FAKE}",
                              f"{stamp(20)} 10.10.1.1 moved from {FAKE} to {REAL}"]


def test_arpwatch_lines_are_evidence_too():
    line = "{} app-linux-01 arpwatch: {} 10.10.1.1 {} ({}) eth0"
    events = linux(LogSource.SYSLOG, line.format(stamp(0), "changed ethernet address", "2:0:0:0:0:66", "2:0:0:0:0:1"),
                   line.format(stamp(9), "flip flop", "2:0:0:0:0:1", "2:0:0:0:0:66"))
    alert, = detect(events).alerts
    assert alert.rule == "arp_spoofing" and REAL in alert.evidence[0] and FAKE in alert.evidence[0]


@pytest.mark.parametrize("events", [
    [arp(n, REAL) for n in range(10)],                                    # the normal case
    [arp(0, REAL), arp(10, FAKE), arp(20, FAKE)],                         # a replaced network card
    [arp(0, REAL, "10.10.1.1"), arp(1, FAKE, "10.10.1.2"), arp(2, REAL, "10.10.1.1")],   # two devices
    [arp(0, REAL, "0.0.0.0"), arp(1, FAKE, "0.0.0.0"), arp(2, REAL, "0.0.0.0")],         # address probes
    [arp(0, REAL), arp(10, FAKE), arp(4000, REAL)],                       # changes far apart
    [arp(0, REAL), arp(1, "broken"), arp(2, REAL)]])
def test_normal_arp_does_not_alert(events):
    report = detect(events)
    assert not report.alerts and report.checked["arp_spoofing"] == len(events)


def arpwatch(seconds, new, old, kind="changed ethernet address"):
    return linux(LogSource.SYSLOG, f"{stamp(seconds)} app-linux-01 arpwatch: {kind} 10.10.1.1 {new} ({old}) eth0")[0]


@pytest.mark.parametrize("events", [
    [arp(0, REAL), arp(10, FAKE), arpwatch(11, FAKE, REAL)],                     # Suricata saw it first
    [arpwatch(10, FAKE, REAL), arpwatch(11, FAKE, REAL)],                        # two hosts run arpwatch
    [arp(-9000, "02:00:00:00:00:99"), arpwatch(0, FAKE, REAL)]])                 # an outdated last MAC
def test_the_old_mac_in_an_arpwatch_line_is_not_a_new_change(events):
    """One replaced network card, reported twice, is still one change."""
    assert rules(events) == []
    alert, = detect(events, Config(arp_min_changes=1)).alerts
    assert alert.count == 1 and len(alert.evidence) == 1 and alert.evidence[0].endswith(f"to {FAKE}")


def test_mixed_arp_sources_count_each_change_once_in_time_order():
    events = [arp(0, REAL), arp(10, FAKE), arpwatch(11, FAKE, REAL), arpwatch(20, REAL, FAKE, "flip flop")]
    alert, = detect(reversed(events)).alerts
    assert alert.evidence == [f"{stamp(10)} 10.10.1.1 moved from {REAL} to {FAKE}",
                              f"{stamp(20)} 10.10.1.1 moved from {FAKE} to {REAL}"]
    times = [event["timestamp_utc"] for event in alert.matched_events]
    assert times == sorted(times)


def test_failover_address_can_be_ignored():
    assert rules([arp(0, REAL), arp(1, FAKE), arp(2, REAL)], arp_ignore_ips=("10.10.1.1",)) == []


def test_alert_time_starts_at_the_first_change():
    alert, = detect([arp(-9000, REAL), arp(0, FAKE), arp(5, REAL)]).alerts
    assert alert.first_event_at == stamp(0)


# --- the engine ---

def test_missing_evidence_is_reported_and_not_called_clean():
    report = detect([failure(0, "s.hr")])
    assert set(report.not_checked) == {"kerberoasting", "arp_spoofing"}
    assert "Suricata ARP" in report.not_checked["arp_spoofing"]
    assert set(detect([]).not_checked) == {"kerberoasting", "password_spraying", "arp_spoofing"}


def test_run_ids_do_not_change_the_alerts():
    """DEP-02: the collectors already removed the tags."""
    def alerts(run_id):
        lines = [f"{stamp(n)} h sshd[7]: Failed password for user{n} from {ATTACKER} port 5 ssh2: RSA "
                 f"X-Exercise-Run-ID={run_id}" for n in range(3)]
        return detect(linux(LogSource.AUTH, *lines)).alerts
    assert alerts(RUN) == alerts(RUN[::-1].replace("-", "")) and RUN not in str(alerts(RUN)) and alerts(RUN)


@pytest.mark.parametrize("change", [
    {"timestamp_utc": "2026-12-01T10:00:00"}, {"timestamp_utc": None}, {"raw_log": "x"}, {"src_ip": "x"},
    {"user": 5}, {"event_type": "auth_failure"}])
def test_wrong_events_are_refused(change):
    with pytest.raises(ValueError):
        detect([failure(0, "s.hr") | change])
    with pytest.raises(ValueError, match="missing"):
        detect([{}])


@pytest.mark.parametrize("settings", [{"spray_min_users": 0}, {"spray_min_users": True}, {"arp_window_sec": "5"},
                                      {"arp_ignore_ips": "10.0.0.1"}])
def test_wrong_settings_are_refused(settings):
    with pytest.raises(ValueError):
        Config(**settings)


# --- command line ---

def test_command_line_on_the_windows_sample(tmp_path, capsys):
    path = tmp_path / "events.jsonl"
    text = "\n".join(json.dumps(event) for event in collect_file(SAMPLE).events)
    for encoding in ("utf-8", "utf-16"):   # PowerShell 5 saves UTF-16
        path.write_text(text, encoding=encoding)
        assert main([str(path)]) == 0
        out, err = capsys.readouterr()
        assert [json.loads(line)["rule"] for line in out.splitlines()] == ["password_spraying", "kerberoasting"]
        assert "arp_spoofing: NOT CHECKED" in err and "18 events, 0 bad lines, 2 alerts" in err


def test_command_line_settings_and_errors(tmp_path, capsys):
    path, settings = tmp_path / "events.jsonl", tmp_path / "settings.json"
    rows = [ssh(n, f"user{n}").model_dump_json() for n in range(3)]
    path.write_text("\n".join([*rows, "broken", '{"event": {}, "tags": {}}']), encoding="utf-8")
    settings.write_text('{"spray_min_users": 4}', encoding="utf-8")
    assert load_config(settings).spray_min_users == 4
    assert main([str(path), "--config", str(settings)]) == 0
    out, err = capsys.readouterr()
    assert out == "" and "line 4:" in err and "line 5:" in err and "3 events, 2 bad lines, 0 alerts" in err
    settings.write_text('{"typo": 4}', encoding="utf-8")
    assert main([str(path), "--config", str(settings)]) == 2
    assert main(["missing.jsonl"]) == 2
