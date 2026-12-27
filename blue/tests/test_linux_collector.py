"""The journal reader and the collector for Kali. Made-up entries; journalctl itself is replaced."""
import json

import httpx
import pytest

from blue import linux_collector as lc
from blue.collectors import collect
from blue.schema import EventType, LogSource, Provenance


def entry(name, message, second=0, **more):
    return {"__CURSOR": f"c{second}", "__REALTIME_TIMESTAMP": str(1_798_000_000_000_000 + second * 1_000_000),
            "_HOSTNAME": "kali", "SYSLOG_IDENTIFIER": name, "_PID": "7", "MESSAGE": message, **more}


def parsed(*entries, provenance=Provenance.SYNTHETIC, **options):
    return collect([json.dumps(e) for e in entries], LogSource.JOURNAL, provenance, **options)


@pytest.mark.parametrize("name, message, kind", [
    ("sshd-session", "Failed password for invalid user x from 203.0.113.9 port 5 ssh2", EventType.AUTH_FAILURE),
    ("sshd", "Accepted publickey for kali from 10.0.2.2 port 5 ssh2: ED25519 SHA256:abc", EventType.AUTH_SUCCESS),
    ("sudo", "    kali : TTY=pts/0 ; PWD=/home/kali ; USER=root ; COMMAND=/usr/bin/id", EventType.SUDO_COMMAND),
    ("sudo", "    kali : a password is required ; PWD=/ ; USER=root ; COMMAND=/usr/bin/true", EventType.SUDO_FAILURE),
    ("CRON", "(root) CMD (run-parts /etc/cron.hourly)", EventType.CRON_EXECUTION),
    ("systemd", "Started cron.service - Regular background program processing daemon.", EventType.SERVICE_START),
    ("kernel", "[UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.9 DST=10.0.2.15 PROTO=TCP SPT=5 DPT=22", EventType.NETWORK_TRAFFIC),
    ("kernel", "usb 1-1: new device", EventType.OTHER)])
def test_journal_entries_become_events(name, message, kind):
    result = parsed(entry(name, message))
    assert not result.errors
    event = result.events[0]
    assert (event.event_type, event.source, event.hostname, event.process) == (kind, LogSource.JOURNAL, "kali", name)
    assert event.timestamp_utc.isoformat() == "2026-12-23T04:26:40+00:00"


def test_odd_entries():
    result = parsed(entry("sshd", [70, 97, 105, 108, 255]), entry("a b:c[1]", "first\nsecond"), entry("sshd", None),
                    {"MESSAGE": "no time"})
    assert [e.raw_log.split(" ", 2)[2] for e in result.events] == ["sshd[7]: Fail\ufffd", "a_b_c_1_[7]: first second", "sshd[7]: "]
    assert [e.line_number for e in result.errors] == [4]
    assert collect(["not json", "[1]", '{"__REALTIME_TIMESTAMP": "9e99"}'], LogSource.JOURNAL, Provenance.LAB).events == []


def test_passwords_in_commands_are_masked_and_log_text_is_not():
    raw = [e.raw_log for e in parsed(
        entry("sudo", "kali : TTY=pts/0 ; COMMAND=/usr/bin/mysql --password=hunter2 --token 'a b' DB_PASSWORD=hunter3"),
        entry("sshd", "Failed password for root from 203.0.113.9 port 5 ssh2")).events]
    assert "hunter" not in raw[0] and "a b" not in raw[0] and raw[0].count("***") == 3
    assert "Failed password for root from 203.0.113.9" in raw[1]


def test_marked_test_events_are_never_lab():
    with pytest.raises(ValueError, match="SYNTHETIC"):
        parsed(entry("sshd", "x", SYNTHETIC="1"), provenance=Provenance.LAB)


@pytest.fixture
def journal(monkeypatch):
    entries = []

    def journalctl(*options):
        assert "sudo" in options
        rows = [e for e in entries if "--since" in options or e["__CURSOR"] > options[options.index("--after-cursor") + 1]]
        return [json.dumps(e) for e in rows]

    monkeypatch.setattr(lc, "_journalctl", journalctl)
    monkeypatch.setattr(lc.shutil, "which", lambda name: name)
    monkeypatch.setattr(lc, "FILES", {})
    return entries


def application(sent, status=201):
    def answer(request):
        sent.append((request.url.path.rsplit("/", 1)[1], request.url.params["provenance"], request.content))
        return httpx.Response(status, json={"events": len(request.content.splitlines()), "bad": 0})
    return httpx.Client(base_url="http://blue", transport=httpx.MockTransport(answer))


def test_only_new_entries_are_sent_and_test_events_apart(journal):
    journal += [entry("sudo", "real", 1, _CMDLINE="private"), entry("sshd", "made up", 2, SYNTHETIC="1"),
                entry("kernel", "usb", 3)]
    state, sent = {}, []
    with application(sent) as client:
        assert lc.collect_once(client, state, Provenance.LAB, None, "-1h") == 2
        assert lc.collect_once(client, state, Provenance.LAB, None, "-1h") == 0
        journal.append(entry("sudo", "later", 4))
        assert lc.collect_once(client, state, Provenance.LAB, None, "-1h") == 1
    assert [(s, p) for s, p, _ in sent] == [("journal", "lab"), ("journal", "synthetic"), ("journal", "lab")]
    assert b"private" not in sent[0][2] and b"later" in sent[2][2]


def test_nothing_is_lost_when_the_application_refuses(journal):
    journal.append(entry("sudo", "real", 1))
    state = {}
    with application([], 500) as client, pytest.raises(ValueError, match="refused"):
        lc.collect_once(client, state, Provenance.LAB, None, "-1h")
    assert state == {}


def test_growing_and_rotated_files(tmp_path):
    path = tmp_path / "eve.json"
    path.write_bytes(b"one\ntwo\nhal")
    data, place = lc.read_file(path, None)
    assert data == b"one\ntwo\n"
    with path.open("ab") as handle:
        handle.write(b"f\n")
    data, place = lc.read_file(path, place)
    assert data == b"half\n"
    path.write_bytes(b"new\n")
    assert lc.read_file(path, place)[0] == b"new\n"
