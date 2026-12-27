"""Features for M06-02: DNS entropy and lateral movement. All events here are synthetic."""
import json
from pathlib import Path

import pytest

from blue.anomaly import FEATURE_NAMES, extract_features
from blue.anomaly.features import entropy, split_name
from blue.cli import main
from blue.collectors import collect, collect_file
from blue.schema import LogSource, Provenance
from blue.windows_adapter import to_events
from blue.windows_collector import collect_file as collect_windows
from blue.windows_collector import collect_text
from blue.windows_collector.__main__ import SAMPLE as WINDOWS_SAMPLE
from blue.windows_collector.inputs import host_assets

SAMPLES = Path(__file__).resolve().parents[1] / "samples"
RUN = "3f1c2a9e-1111-4222-8333-abcdefabcdef"


def events(lines, source):
    result = collect(lines, source, Provenance.SYNTHETIC)
    assert not result.errors, result.errors
    return result.events


def dns(name, second=0, src="10.10.1.21", **extra):
    record = {"timestamp": f"2026-12-01T10:00:{second:02d}+0000", "event_type": "dns",
              "src_ip": src, "src_port": 40000, "dest_ip": "10.10.1.10", "dest_port": 53,
              "dns": {"type": "query", "rrname": name}}
    return json.dumps(record | extra)


def dns_row(*names):
    rows = extract_features(events([dns(n) for n in names], LogSource.SURICATA))
    assert len(rows) == 1
    return rows[0].values


def login(host, result="Accepted", user="bob", src="10.10.2.27", time="10:00:00", tail=""):
    return (f"2026-12-01T{time}Z {host} sshd[1]: {result} password for {user} "
            f"from {src} port 5 ssh2{tail}")


def test_entropy():
    assert entropy("") == 0 and entropy("aaaa") == 0
    assert entropy("abab") == pytest.approx(1) and entropy("abcdefgh") == pytest.approx(3)
    assert split_name("A.B.Example.COM.") == ("ab", "example.com")


def test_random_subdomains_score_higher_than_normal_names():
    normal = dns_row("www.example.com", "mail.example.com", "example.com")
    tunnel = dns_row(*(f"{chunk}.t.example.net" for chunk in
                       ("mzxw6ytboi4dqnbv", "gq3tknrxha2tsmjq", "nb2hi4dthixs9k7p")))
    assert tunnel["dns_entropy_mean"] > normal["dns_entropy_mean"] + 1
    assert tunnel["dns_subdomain_length_max"] == 17
    assert tunnel["dns_subdomains_per_domain_max"] == 3 and normal["dns_unique_names"] == 3


def test_repeats_answers_and_reverse_lookups_do_not_inflate_dns():
    answer = dns("a1.example.com", src="10.10.1.10", src_port=53, dest_ip="10.10.1.21", dest_port=40000)
    lines = [dns("a1.example.com"), dns("A1.Example.com."), answer, dns("21.1.10.10.in-addr.arpa")]
    rows = extract_features(events(lines, LogSource.SURICATA))
    assert [r.src_ip for r in rows] == ["10.10.1.21"]
    assert rows[0].values["dns_unique_names"] == 1 and rows[0].values["lat_targets"] == 0


def test_logins_on_several_hosts():
    lines = [login("app-linux-01", "Failed", "alice"), login("app-linux-01"),
             login("db-linux-01"), login("file-srv-01", "Failed", "root")]
    values = extract_features(events(lines, LogSource.AUTH))[0].values
    assert (values["lat_targets"], values["lat_login_targets"], values["lat_admin_targets"]) == (3, 2, 3)
    assert (values["lat_users"], values["lat_auth_failures"]) == (3, 2)


def test_same_failure_in_two_logs_counts_once():
    line = login("app-linux-01", "Failed")
    both = events([line], LogSource.AUTH) + events([line], LogSource.SYSLOG)
    assert extract_features(both)[0].values["lat_auth_failures"] == 1


def test_network_events_and_logins_name_the_same_host_once():
    packet = ("2026-12-01T10:00:00Z h kernel: [UFW BLOCK] IN=eth0 OUT= SRC=10.10.2.27 "
              "DST={} PROTO=TCP SPT=5 DPT={}")
    lines = [packet.format("10.10.1.21", 22), packet.format("10.10.1.22", 5432),
             packet.format("203.0.113.50", 22)]
    both = events(lines, LogSource.FIREWALL) + events([login("app-linux-01")], LogSource.AUTH)
    values = extract_features(both)[0].values
    assert (values["lat_targets"], values["lat_admin_targets"]) == (2, 1)   # outside address ignored
    assert values["lat_blocked_connections"] == 2


def test_pivot_source_that_was_logged_in_to():
    lines = [login("app-linux-01", src="10.10.2.27", time="10:00:00"),
             login("db-linux-01", src="10.10.1.21", time="10:01:00")]
    rows = extract_features(events(lines, LogSource.AUTH))
    assert {r.src_ip: r.values["lat_source_was_target"] for r in rows} == {
        "10.10.2.27": 0, "10.10.1.21": 1}


def test_windows_split_by_time_and_provenance():
    early, late = events([login("app-linux-01"), login("db-linux-01", time="10:06:00")], LogSource.AUTH)
    assert len(extract_features([early, late])) == 2
    assert len(extract_features([early, late], window_seconds=600)) == 1
    lab = late.model_copy(update={"provenance": Provenance.LAB})
    assert len(extract_features([early, lab], window_seconds=600)) == 2
    with pytest.raises(ValueError):
        extract_features([], window_seconds=0)


def test_model_input_is_fixed_numbers_and_ignores_exercise_tags():
    def run(run_id):
        line = login("app-linux-01", tail=f": X-Exercise-Run-ID={run_id}")
        record = dns("x9.example.com", **{"X-Exercise-Run-ID": run_id})
        return extract_features(events([line], LogSource.AUTH) + events([record], LogSource.SURICATA))

    first, second = run(RUN), run("9b7d5c3a-2222-4333-9444-0123456789ab")
    assert first == second
    for row in first:
        assert tuple(row.values) == FEATURE_NAMES and len(row.vector()) == len(FEATURE_NAMES)
        assert all(type(v) is float for v in row.vector())


@pytest.mark.parametrize("name, source", [
    ("auth.log", LogSource.AUTH), ("syslog.log", LogSource.SYSLOG), ("audit.log", LogSource.AUDITD),
    ("eve.json", LogSource.SURICATA), ("firewall.log", LogSource.FIREWALL)])
def test_works_on_every_existing_sample(name, source):
    result = collect_file(SAMPLES / name, source, Provenance.SYNTHETIC)
    for row in extract_features(result.events):
        assert len(row.vector()) == len(FEATURE_NAMES)


# Regression tests from the review of features.py

@pytest.mark.parametrize("name, expected", [
    ("www.example.com.eg", ("www", "example.com.eg")),
    ("example.com.eg", ("", "example.com.eg")),
    ("a.b.uni.edu.eg", ("ab", "uni.edu.eg")),
    ("x.shop.co.uk", ("x", "shop.co.uk")),
    ("x.sci.eg", ("", "x.sci.eg")),
    ("a.example.de", ("a", "example.de")),
    ("a.example.com", ("a", "example.com")),
    ("com.eg", ("", "com.eg")),
])
def test_parent_domain(name, expected):
    assert split_name(name) == expected


def test_country_domains_are_not_merged_into_one_parent():
    values = dns_row("a1.shop.com.eg", "b2.bank.com.eg", "c3.news.com.eg")
    assert values["dns_subdomains_per_domain_max"] == 1 and values["dns_subdomain_length_max"] == 2


def failed(host, count, source=LogSource.AUTH, minute=0):
    lines = [login(host, "Failed", time=f"10:{minute:02d}:{i:02d}") for i in range(count)]
    return events(lines, source)


def features(found):
    return extract_features(found)[0].values


def test_failures_on_different_hosts_from_different_logs_are_added():
    found = failed("app-linux-01", 3) + failed("db-linux-01", 2, LogSource.SYSLOG)
    assert features(found)["lat_auth_failures"] == 5
    assert features(found + failed("app-linux-01", 3, LogSource.SYSLOG))["lat_auth_failures"] == 5


def audit_failures(node=""):
    lines = [f'{node}type=USER_AUTH msg=audit({1796119200 + i}.0:{i}): acct="bob" '
             f"addr=10.10.2.27 res=failed" for i in range(3)]
    return events(lines, LogSource.AUDITD)


def test_auditd_failures_without_a_host_name_are_counted_once():
    assert features(audit_failures())["lat_auth_failures"] == 3
    both = audit_failures() + failed("app-linux-01", 3)
    assert features(both)["lat_auth_failures"] == 3


def test_a_burst_differs_from_slow_failures():
    fast = features(failed("app-linux-01", 6))
    slow = features(events([login("app-linux-01", "Failed", time=f"10:0{i}:00") for i in range(5)]
                           + [login("app-linux-01", "Failed", time="10:04:30")], LogSource.AUTH))
    assert fast["lat_auth_failures"] == slow["lat_auth_failures"] == 6
    assert (fast["auth_failure_burst"], slow["auth_failure_burst"]) == (6, 2)


def test_a_burst_across_a_window_edge_is_seen():
    lines = [login("app-linux-01", "Failed", time=t)
             for t in ("10:04:57", "10:04:58", "10:04:59", "10:05:00", "10:05:01")]
    rows = extract_features(events(lines, LogSource.AUTH))
    assert [r.values["auth_failure_burst"] for r in rows] == [3, 5]


def test_first_seen_targets():
    lines = [login("app-linux-01", time="10:00:00"), login("app-linux-01", time="10:06:00"),
             login("db-linux-01", time="10:07:00")]
    rows = extract_features(events(lines, LogSource.AUTH))
    assert [(r.values["lat_targets"], r.values["lat_new_targets"]) for r in rows] == [(1, 1), (2, 1)]


def windows_events(result):
    return to_events(result.events, Provenance.SYNTHETIC)


def host_maps():
    assets = host_assets()
    return ({n: a["ip"] for n, a in assets.items()}, {n: a["asset_id"] for n, a in assets.items()})


def test_windows_collector_output_becomes_events_and_features():
    found = windows_events(collect_windows(WINDOWS_SAMPLE, *host_maps()))
    assert len(found) == 18 and {e.source for e in found} == {LogSource.WINDOWS}
    failures = [e for e in found if e.event_type == "auth_failure"]
    assert len(failures) == 3 and failures[0].host_id and failures[0].hostname == "dc-01"
    row = next(r for r in extract_features(found) if r.values["lat_auth_failures"])
    assert (row.src_ip, row.values["lat_users"], row.values["auth_failure_burst"]) == ("10.10.2.27", 3, 3)


def test_windows_sample_cannot_be_called_lab():
    with pytest.raises(ValueError, match="SYNTHETIC"):
        to_events(collect_windows(WINDOWS_SAMPLE).events, Provenance.LAB)


def test_run_id_does_not_change_windows_features():
    text = WINDOWS_SAMPLE.read_text(encoding="utf-8")

    def run(run_id):
        tagged = text.replace("</EventData>",
                              f'<Data Name="X-Exercise-Run-ID">{run_id}</Data></EventData>')
        found = windows_events(collect_text(tagged, *host_maps()))
        assert all(run_id not in e.raw_log for e in found)
        return extract_features(found)

    assert run(RUN) == run("9b7d5c3a-2222-4333-9444-0123456789ab")


def test_cli_does_not_offer_windows_parsing(capsys):
    with pytest.raises(SystemExit):
        main(["parse", "x", "--source", "windows", "--provenance", "lab"])
    assert "invalid choice" in capsys.readouterr().err
