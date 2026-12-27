"""A SYNTHETIC labelled test set with Linux and Windows logs. It is never used for training.

It uses another seed than the training data. In every second scenario the logins are Windows events (4624/4625)
instead of SSH lines, a form the model has never seen. Four extra stories cover the Kerberos and ARP rules.
"""
import json
import random
import re
from dataclasses import dataclass
from functools import lru_cache

from blue.anomaly.dataset import BENIGN, KINDS, MALICIOUS, Line, _time, scenario_lines
from blue.collectors import collect
from blue.schema import Event, LogSource, Provenance
from blue.windows_adapter import to_events
from blue.windows_collector import collect_text
from blue.windows_collector.__main__ import SAMPLE
from blue.windows_collector.inputs import host_assets
from blue.windows_collector.parser import parse_event, split_events

TEST_SEED = 2027
_SSH = re.compile(r"(\S+) (\S+) sshd\[7\]: (Accepted|Failed) password for (\S+) from (\S+) port")


@dataclass(frozen=True)
class Case:
    case_id: str
    kind: str
    label: str
    system: str                    # "linux" or "windows": where the logins were logged
    events: tuple[Event, ...]


@lru_cache(maxsize=1)
def _samples() -> dict[int, tuple[str, object]]:
    """One synthetic Windows event per ID, used as a form to fill in."""
    return {parse_event(raw).event_id: (raw, parse_event(raw))
            for raw in split_events(SAMPLE.read_text(encoding="utf-8"))}


def _windows(event_id: int, time: str, host: str, **data: str) -> str:
    raw, old = _samples()[event_id]
    for name, value in data.items():
        raw = raw.replace(f'Name="{name}">{old.data[name]}<', f'Name="{name}">{value}<')
    return raw.replace(old.time_created, time).replace(f"<Computer>{old.computer}<", f"<Computer>{host}.paylab.test<")


def _to_events(lines: list[Line], xml: list[str]) -> tuple[Event, ...]:
    events: list[Event] = []
    for source in LogSource:
        result = collect([text for origin, text in lines if origin is source], source, Provenance.SYNTHETIC)
        if result.errors:
            raise ValueError(f"unreadable test line: {result.errors[0]}")
        events += result.events
    if xml:
        hosts = host_assets()
        result = collect_text("\n".join(xml), {n: a["ip"] for n, a in hosts.items()},
                              {n: a["asset_id"] for n, a in hosts.items()})
        if result.errors or result.skipped:
            raise ValueError(f"unreadable Windows test event: {result.errors[:1]}")
        events += to_events(result.events, Provenance.SYNTHETIC)
    return tuple(events)


def _windows_logins(lines: list[Line]) -> tuple[list[Line], list[str]]:
    rest, xml = [], []
    for source, text in lines:
        match = _SSH.match(text) if source is LogSource.AUTH else None
        if match:
            time, host, result, user, address = match.groups()
            xml.append(_windows(4624 if result == "Accepted" else 4625, time.replace("+00:00", "Z"), host,
                                TargetUserName=user, IpAddress=address))
        else:
            rest.append((source, text))
    return rest, xml


def _tickets(rng: random.Random, weak: bool) -> tuple[list[Line], list[str]]:
    source, user = f"10.10.2.{rng.randint(100, 199)}", f"s.user{rng.randint(1, 30):02d}"
    return [], [_windows(4769, _time(rng.uniform(0, 250)).replace("+00:00", "Z"), "dc-01", ServiceName=f"svc.app{n}",
                         TicketEncryptionType="0x17" if weak else "0x12", TargetUserName=f"{user}@PAYLAB.TEST",
                         IpAddress=f"::ffff:{source}") for n in range(rng.randint(1, 5))]


def _arp(rng: random.Random, macs: list[str]) -> tuple[list[Line], list[str]]:
    address, second, lines = f"10.10.1.{rng.choice((10, 21, 22, 30))}", 0.0, []
    for mac in macs:
        second += rng.uniform(5, 50)
        lines.append((LogSource.SURICATA, json.dumps({
            "timestamp": _time(second), "event_type": "arp",
            "arp": {"opcode": "reply", "src_mac": mac, "src_ip": address, "dest_ip": "10.10.1.99"}})))
    return lines, []


_OWNER, _OTHER = "02:00:00:00:00:01", "02:00:00:00:00:66"
_EXTRA = {
    "kerberoasting": (MALICIOUS, lambda rng: _tickets(rng, weak=True)),
    "normal_tickets": (BENIGN, lambda rng: _tickets(rng, weak=False)),
    "arp_spoofing": (MALICIOUS, lambda rng: _arp(rng, [_OWNER, _OTHER] * rng.randint(2, 4))),
    "replaced_network_card": (BENIGN, lambda rng: _arp(rng, [_OWNER] * rng.randint(1, 3)
                                                       + [_OTHER] * rng.randint(1, 3))),
}


def build_testset(per_kind: int = 20, seed: int = TEST_SEED) -> list[Case]:
    cases = []
    for kind, (label, _) in KINDS.items():
        for number in range(per_kind):
            lines, xml = scenario_lines(kind, number, seed), []
            if number % 2:
                lines, xml = _windows_logins(lines)
            cases.append(Case(f"{kind}-{number:03d}", kind, label, "windows" if number % 2 else "linux",
                              _to_events(lines, xml)))
    for kind, (label, story) in _EXTRA.items():
        system = "windows" if kind in ("kerberoasting", "normal_tickets") else "linux"
        for number in range(per_kind):
            cases.append(Case(f"{kind}-{number:03d}", kind, label, system,
                              _to_events(*story(random.Random(f"{seed}/{kind}/{number}")))))
    return cases
