"""Parsing, normalization, timestamps, malformed input and provenance (M05-03, M05-04)."""
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from blue.collectors import MAX_LINE, collect, collect_file
from blue.schema import Event, EventType, LogSource, Provenance

SAMPLES = Path(__file__).resolve().parents[1] / "samples"
SYNTHETIC = Provenance.SYNTHETIC
UBUNTU_01 = "a1000000-0000-4000-8000-000000000007"


def sample(name, source):
    return collect_file(SAMPLES / name, source, SYNTHETIC)


def one(line, source=LogSource.AUTH, **options):
    result = collect([line], source, SYNTHETIC, **options)
    assert not result.errors, result.errors
    return result.events[0]


def auth(message, process="sshd"):
    return one(f"2026-12-25T08:00:00Z app-linux-01 {process}[7]: {message}")


def test_auth_sample():
    result = sample("auth.log", LogSource.AUTH)
    assert [e.event_type for e in result.events] == [
        "auth_success", "auth_failure", "auth_failure", "auth_failure",
        "sudo_command", "sudo_denied", "sudo_failure"]
    assert [(e.line_number, e.reason) for e in result.errors] == [(9, "not a syslog line")]
    success, failure = result.events[0], result.events[1]
    assert (success.user, str(success.src_ip)) == ("s.linux", "10.10.3.20")
    assert (failure.user, failure.attributes["invalid_user"]) == ("test", "true")
    assert str(failure.host_id) == UBUNTU_01
    assert failure.raw_log.endswith("port 40001 ssh2")
    assert failure.mitre_hint is None


def test_hints_only_where_the_line_supports_them():
    hints = {e.event_type: e.mitre_hint
             for name, source in (("auth.log", LogSource.AUTH), ("syslog.log", LogSource.SYSLOG))
             for e in sample(name, source).events if e.mitre_hint}
    assert hints == {"sudo_denied": "T1548.003", "cron_change": "T1053.003"}


def test_syslog_sample():
    result = sample("syslog.log", LogSource.SYSLOG)
    assert [e.event_type for e in result.events] == [
        "cron_execution", "cron_change", "service_start", "outbound_connection", "other"]
    outbound = result.events[3]
    assert (str(outbound.dst_ip), outbound.attributes["dst_port"]) == ("10.10.66.6", "4444")


def test_auditd_sample_joins_records():
    result = sample("audit.log", LogSource.AUDITD)
    assert not result.errors
    outbound, cron, systemd, login = result.events
    assert (str(outbound.dst_ip), outbound.attributes["dst_port"]) == ("10.10.66.6", "4444")
    assert outbound.process == "/usr/bin/curl" and outbound.mitre_hint is None
    assert outbound.raw_log.count("\n") == 1
    assert (cron.event_type, cron.mitre_hint) == ("cron_change", "T1053.003")
    assert cron.attributes["path"] == "/etc/cron.d/example-job"
    assert (systemd.event_type, systemd.mitre_hint) == ("systemd_change", "T1543.002")
    assert (login.event_type, login.user, str(login.src_ip)) == ("auth_failure", "s.hr", "10.10.66.6")


def test_auditd_enriched_names_and_hex_command():
    line = ('type=EXECVE msg=audit(1.0:1): argc=2 a0="echo" a1=68656C6C6F20776F726C64')
    assert one(line, LogSource.AUDITD).attributes["command"] == "echo hello world"
    line = ('type=SYSCALL msg=audit(1.0:2): arch=c000003e syscall=42 success=no auid=1001 '
            'comm="nc"\x1dSYSCALL=connect AUID="s.developer"\n')
    assert one(line, LogSource.AUDITD).user == "s.developer"


def test_reading_a_cron_file_is_not_a_change():
    lines = ['type=SYSCALL msg=audit(2.0:1): syscall=257 comm="cat" key=(null)',
             'type=PATH msg=audit(2.0:1): name="/etc/crontab" nametype=NORMAL']
    assert collect(lines, LogSource.AUDITD, SYNTHETIC).events[0].event_type == EventType.OTHER


def test_timestamps_are_converted_to_utc():
    event = sample("auth.log", LogSource.AUTH).events[0]
    assert event.timestamp_utc == datetime(2026, 12, 25, 8, 0, 1, tzinfo=timezone.utc)
    old = one("Dec  5 10:00:00 app-linux-01 sshd[1]: hello", year=2026,
              utc_offset=timezone(timedelta(hours=2)))
    assert old.timestamp_utc.isoformat() == "2026-12-05T08:00:00+00:00"


@pytest.mark.parametrize("line, reason", [
    ("Dec  5 10:00:00 h sshd[1]: x", "give --year"),
    ("2026-12-05T10:00:00 h sshd[1]: x", "give --utc-offset"),
    ("2026-13-45T10:00:00Z h sshd[1]: x", "bad timestamp"),
    ("9999-12-31T23:59:59-02:00 h sshd[1]: x", "bad timestamp"),
    ("\x00\x01 garbage", "not a syslog line"),
    ("x" * (MAX_LINE + 1), "longer than"),
], ids=["no_year", "no_offset", "month_13", "year_9999", "binary", "too_long"])
def test_bad_lines_are_reported_and_do_not_stop_the_run(line, reason):
    good = "2026-12-25T08:00:00Z h sshd[1]: hello"
    result = collect([line, good], LogSource.AUTH, SYNTHETIC)
    assert len(result.events) == 1 and reason in result.errors[0].reason


def test_attacker_chosen_user_name_cannot_fake_the_source_address():
    event = auth("Failed password for invalid user a from 1.1.1.1 port 1 ssh2 "
                 "from 10.10.66.6 port 5 ssh2")
    assert str(event.src_ip) == "10.10.66.6"


def test_attacker_text_in_a_command_cannot_change_the_sudo_result():
    event = auth("alice : TTY=pts/0 ; PWD=/ ; USER=root ; "
                 "COMMAND=/bin/echo NOT in sudoers ; incorrect password", process="sudo")
    assert event.event_type == EventType.SUDO_COMMAND


def test_repeated_messages_keep_their_count():
    event = auth("message repeated 4 times: [ Failed password for root from 10.10.66.6 port 5 ssh2]")
    assert event.attributes["repeat_count"] == "4"


def test_missing_optional_fields():
    event = auth("Failed password for invalid user  from UNKNOWN port 5 ssh2")
    assert event.user is None and event.src_ip is None
    assert one("2026-12-25T08:00:00Z unknown-pc sshd: hi").host_id is None


def test_schema_rejects_wrong_data():
    good = sample("auth.log", LogSource.AUTH).events[0].model_dump()
    for change in ({"extra": 1}, {"src_ip": "999.1.1.1"}, {"provenance": "real"},
                   {"timestamp_utc": datetime(2026, 1, 1)}, {"raw_log": ""}):
        with pytest.raises(ValidationError):
            Event.model_validate(good | change)


def test_provenance_is_recorded_and_synthetic_files_cannot_be_called_lab():
    assert {e.provenance for e in sample("audit.log", LogSource.AUDITD).events} == {SYNTHETIC}
    with pytest.raises(ValueError, match="SYNTHETIC"):
        collect_file(SAMPLES / "auth.log", LogSource.AUTH, Provenance.LAB)


def test_asset_option():
    line = "2026-12-25T08:00:00Z my-ubuntu-vm sshd: hi"
    assert str(one(line, asset="app-linux-01").host_id) == UBUNTU_01
    with pytest.raises(ValueError, match="unknown asset"):
        one(line, asset="nope")
