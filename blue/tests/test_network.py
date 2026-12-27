"""Suricata and firewall logs (M05-01), and their exercise tags (DEP-02). All data is SYNTHETIC."""
import base64
import json
from pathlib import Path

import pytest

from blue.cli import main
from blue.collectors import MAX_EVE_LINE, collect, collect_file
from blue.schema import LogSource, Provenance

SAMPLES = Path(__file__).resolve().parents[1] / "samples"
SYNTHETIC = Provenance.SYNTHETIC
FIREWALL, WEB, DC, LINUX = (f"a1000000-0000-4000-8000-00000000000{n}" for n in (1, 2, 6, 7))
RUN = "3f1c2a9e-1111-4222-8333-abcdefabcdef"
OTHER_RUN = "9b7d5c3a-2222-4333-9444-0123456789ab"


def eve(**change):
    return json.dumps({"timestamp": "2026-12-01T10:00:00.000000+0000", "event_type": "alert",
                       "src_ip": "10.10.2.27", "dest_ip": "10.10.0.11",
                       "alert": {"signature": "x", "category": "Web Application Attack"}} | change)


def suricata(line, **options):
    result = collect([line], LogSource.SURICATA, SYNTHETIC, **options)
    assert not result.errors, result.errors
    return result.events[0]


def firewall(message, **options):
    result = collect([f"2026-12-01T10:00:00Z web-portal-01 kernel: {message}"], LogSource.FIREWALL,
                     SYNTHETIC, **options)
    assert not result.errors, result.errors
    return result.events[0]


def test_suricata_sample():
    result = collect_file(SAMPLES / "eve.json", LogSource.SURICATA, SYNTHETIC)
    assert not result.errors
    assert [e.event_type for e in result.events] == [
        "network_traffic", "network_alert", "network_traffic", "network_alert", "network_alert",
        "network_traffic", "other"]
    assert [e.mitre_hint for e in result.events] == [None, "T1046", None, "T1190", None, None, None]
    # the target asset, or the origin when the target is outside the company
    assert [str(e.host_id) for e in result.events] == [DC, WEB, WEB, WEB, LINUX, LINUX, "None"]
    dns, scan = result.events[:2]
    assert dns.attributes["dns_query"] == "payments-api-01.paylab.test"
    assert (str(scan.src_ip), str(scan.dst_ip), scan.attributes["dst_port"]) == ("10.10.2.27", "10.10.0.11", "3000")
    assert scan.timestamp_utc.isoformat() == "2026-12-01T09:50:12.310000+00:00"


def test_firewall_sample():
    result = collect_file(SAMPLES / "firewall.log", LogSource.FIREWALL, SYNTHETIC)
    assert not result.errors
    assert [(e.event_type.value, e.attributes.get("action"), e.attributes.get("direction"))
            for e in result.events] == [
        ("network_traffic", "blocked", "inbound"), ("network_traffic", "blocked", "inbound"),
        ("network_traffic", "allowed", "inbound"), ("other", None, None),
        ("outbound_connection", "blocked", "outbound"), ("network_traffic", "blocked", "inbound")]
    first = result.events[0]
    assert (str(first.host_id), str(first.src_ip), str(first.dst_ip)) == (WEB, "10.10.2.27", "10.10.0.11")
    assert first.attributes["dst_port"] == "22" and first.mitre_hint is None


def test_host_id_falls_back_to_the_sensor():
    outside = {"src_ip": "203.0.113.5", "dest_ip": "203.0.113.6"}
    assert str(suricata(eve(**outside, host="fw-edge-01")).host_id) == FIREWALL
    assert str(suricata(eve(**outside), asset="fw-edge-01").host_id) == FIREWALL
    assert str(suricata(eve(), asset="fw-edge-01").host_id) == WEB
    assert suricata(eve(**outside)).host_id is None


@pytest.mark.parametrize("alert, hint", [
    ({"metadata": {"mitre_technique_id": ["T1110.003"]}}, "T1110.003"),
    ({"metadata": {"mitre_technique_id": ["nonsense"]}}, None), ({"metadata": []}, None), (None, None)])
def test_suricata_hint(alert, hint):
    assert suricata(eve(alert=alert)).mitre_hint == hint


@pytest.mark.parametrize("dns", [{"rrname": "a.test"}, {"query": [{"rrname": "a.test"}]},
                                 {"queries": [{"rrname": "a.test"}]}])
def test_dns_question_of_old_and_new_versions(dns):
    assert suricata(eve(event_type="dns", dns=dns)).attributes["dns_query"] == "a.test"


@pytest.mark.parametrize("line, reason", [
    ("{", "not a JSON"), ("[]", "not a Suricata"), ("{}", "not a Suricata"),
    (eve(timestamp=None), "bad timestamp"), (eve(timestamp="2026-12-01T10:00:00"), "no time zone"),
    ("x" * (MAX_EVE_LINE + 1), "longer than")],
    # pytest puts the ID into an environment variable, and Windows allows 32767 characters there.
    ids=["broken_json", "json_list", "empty_object", "no_time", "no_time_zone", "too_long"])
def test_bad_suricata_lines_do_not_stop_the_run(line, reason):
    result = collect([line, eve()], LogSource.SURICATA, SYNTHETIC)
    assert len(result.events) == 1 and reason in result.errors[0].reason


def test_firewall_details():
    icmp = firewall("[UFW BLOCK] IN=eth0 OUT= SRC=10.0.0.1 DST=10.0.0.2 PROTO=ICMP TYPE=3 "
                    "[SRC=10.0.0.2 DST=10.0.0.9 PROTO=TCP SPT=1 DPT=2 ]")
    assert (str(icmp.src_ip), str(icmp.dst_ip), icmp.attributes["protocol"]) == ("10.0.0.1", "10.0.0.2", "ICMP")
    routed = firewall("IPTABLES-DROP: IN=eth0 OUT=eth1 SRC=fd00::5 DST=fd00::1 PROTO=UDP")
    assert (routed.attributes["direction"], routed.attributes["action"]) == ("forwarded", "blocked")
    assert firewall("LAB: IN=eth0 OUT= SRC=10.0.0.1 DST=10.0.0.2").attributes["action"] == "logged"


# --- exercise tags ---

def _request(run_id):
    return (f"GET /a HTTP/1.1\r\nHost: \"web\"\r\nX-Exercise-Run-ID: {run_id}\r\n"
            f"X-Attack-Stage: recon\r\n\r\n")


def _encoded(text):
    return base64.b64encode(text.encode()).decode()


def _forms(run_id):
    header = {"name": "X-Exercise-Run-ID", "value": run_id}
    return {
        "header list": {"http": {"url": "/a", "request_headers": [{"name": "Host", "value": "web"}, header]}},
        "custom header": {"http": {"url": "/a", "x-exercise-run-id": run_id}},
        "payload": {"payload": _encoded(_request(run_id))},
        "payload_printable": {"payload_printable": _request(run_id)},
        "cut payload": {"payload_printable": _request(run_id)[:70]},
        "packet": {"packet": base64.b64encode(b"\x02\x00\xff\x08" + _request(run_id).encode()).decode()},
        "body": {"http": {"url": "/a", "http_request_body": _encoded(f"exercise_run_id={run_id}")}},
        "url": {"http": {"url": f"/a?exercise_run_id={run_id}"}},
        "bare id": {"payload": _encoded(_request(run_id)), "http": {"url": f"/tmp/{run_id}"}},
    }


@pytest.mark.parametrize("form", _forms(RUN))
def test_run_ids_never_reach_a_suricata_event(form):
    """The same record of two different runs gives the same event: nothing is left to learn from."""
    events, tags = zip(*[(r.events[0].model_dump(mode="json"), r.tags[0]) for r in (
        collect([eve(**_forms(run)[form])], LogSource.SURICATA, SYNTHETIC) for run in (RUN, OTHER_RUN))])
    assert events[0] == events[1]
    dumped = json.dumps(events[0]).lower()
    assert RUN[:8] not in dumped and "run-id" not in dumped and "run_id" not in dumped
    assert "attack-stage" not in dumped and "recon" not in dumped
    if form != "cut payload":   # still available for scoring
        assert (tags[0].run_ids, tags[1].run_ids) == ((RUN,), (OTHER_RUN,))


def test_a_payload_leaves_no_trace_of_the_tag():
    tagged = suricata(eve(payload=_encoded(_request(RUN)), http={"url": "/a"}))
    assert tagged == suricata(eve(payload=_encoded("GET /a"), http={"url": "/a"}))


def test_run_id_is_removed_from_other_records_too():
    lines = [eve(payload=_encoded(_request(RUN))), eve(event_type="dns", dns={"rrname": f"{RUN}.lab.test"})]
    events = collect(lines, LogSource.SURICATA, SYNTHETIC).events
    assert len(events) == 2 and RUN not in str(events)


def test_firewall_tags_are_removed():
    packet = "IN=eth0 OUT= SRC=10.10.2.27 DST=10.10.0.11 PROTO=TCP DPT=22"
    line = f"2026-12-01T10:00:00Z web-portal-01 kernel: [UFW BLOCK] {packet} X-Exercise-Run-ID={RUN}"
    result = collect([line], LogSource.FIREWALL, SYNTHETIC)
    assert RUN not in str(result.events) and result.tags[0].run_ids == (RUN,)
    assert result.events[0].attributes["dst_port"] == "22"


# --- command line ---

@pytest.mark.parametrize("name, source, count", [("eve.json", "suricata", 7), ("firewall.log", "firewall", 6)])
def test_command_line(name, source, count, capsys):
    arguments = ["parse", str(SAMPLES / name), "--source", source, "--provenance"]
    assert main([*arguments, "synthetic"]) == 0
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert len(rows) == count and {row["provenance"] for row in rows} == {"synthetic"}
    assert main([*arguments, "lab"]) == 2   # a file marked SYNTHETIC cannot be called lab
    assert "SYNTHETIC" in capsys.readouterr().err
