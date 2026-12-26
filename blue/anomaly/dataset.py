"""A SYNTHETIC labelled dataset for the behavioural model (SRS M06-02). Made up, not recorded traffic.

A scenario is one story: what one actor does during a few time windows. It is written as log lines, read
by the real collectors and turned into features, so training data takes the same path as real logs.
Every row of a scenario has the scenario's label. The benign stories include lookalikes of each attack.
"""
import json
import random
from base64 import b32encode
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from blue.anomaly.features import FeatureRow, extract_features
from blue.collectors import collect
from blue.schema import Event, LogSource, Provenance

SEED = 42
BENIGN, MALICIOUS = "Benign", "Malicious"
WINDOW = 300                       # seconds, the default of extract_features
START = datetime(2026, 12, 1, 8, 0, tzinfo=timezone.utc)
Line = tuple[LogSource, str]

_HOSTS = {"web-portal-01": "10.10.0.11", "payments-api-01": "10.10.1.12", "mobile-api-01": "10.10.0.13",
          "app-linux-01": "10.10.1.21", "db-linux-01": "10.10.1.22", "siem-01": "10.10.3.5",
          "hr-portal-01": "10.10.2.40", "dev-wiki-01": "10.10.2.50"}
_USERS = [f"s.user{n:02d}" for n in range(1, 31)]
_SITES = ("example.com", "example.net", "example.org", "bank.example", "news.example", "uni.edu.eg", "shop.com.eg")
_WORDS = ("www", "mail", "api", "static", "login", "img", "docs", "cdn", "support", "calendar")


@dataclass(frozen=True)
class Scenario:
    scenario_id: str               # for splitting and reports, never for the model
    kind: str
    label: str
    rows: tuple[FeatureRow, ...]


# --- one log line ---

def _time(second: float) -> str:
    return (START + timedelta(seconds=second)).isoformat(timespec="milliseconds")


def _dns(second: float, src: str, name: str) -> Line:
    return LogSource.SURICATA, json.dumps({
        "timestamp": _time(second), "event_type": "dns", "src_ip": src, "src_port": 40000,
        "dest_ip": "10.10.1.10", "dest_port": 53, "dns": {"type": "query", "rrname": name}})


def _login(second: float, src: str, host: str, user: str, ok: bool) -> Line:
    result = "Accepted" if ok else "Failed"
    return LogSource.AUTH, f"{_time(second)} {host} sshd[7]: {result} password for {user} from {src} port 40001 ssh2"


def _packet(second: float, src: str, host: str, port: int, allowed: bool) -> Line:
    return LogSource.FIREWALL, (f"{_time(second)} {host} kernel: [UFW {'ALLOW' if allowed else 'BLOCK'}] IN=eth0 OUT= "
                                f"SRC={src} DST={_HOSTS[host]} PROTO=TCP SPT=40002 DPT={port}")


# --- the stories. Each gets its own random generator and returns log lines. ---

def _workstation(rng: random.Random) -> str:
    return f"10.10.2.{rng.randint(100, 199)}"


def _within(rng: random.Random, window: int, seconds: float = WINDOW - 1) -> float:
    """A random moment in the first `seconds` of a window."""
    return window * WINDOW + rng.uniform(0, seconds)


def _random_name(rng: random.Random, size: int, base32: bool) -> str:
    """`size` bytes as text. Both normal services and tunnels use both spellings."""
    data = rng.randbytes(size)
    return b32encode(data).decode().rstrip("=").lower() if base32 else data.hex()


def _browse(rng: random.Random, src: str, window: int) -> list[Line]:
    """Ordinary lookups and web visits. Attackers' computers do this too."""
    lines = [_dns(_within(rng, window), src, f"{rng.choice(_WORDS)}.{rng.choice(_SITES)}")
             for _ in range(rng.randint(1, 15))]
    if rng.random() < 0.6:
        lines.append(_packet(_within(rng, window), src, "web-portal-01", 443, True))
    return lines


def office_work(rng: random.Random) -> list[Line]:
    src, user, host = _workstation(rng), rng.choice(_USERS), rng.choice(list(_HOSTS))
    lines = []
    for window in range(rng.randint(2, 5)):
        lines += _browse(rng, src, window)
        if rng.random() < 0.4:
            lines.append(_login(_within(rng, window), src, host, user, True))
    return lines


def cdn_lookups(rng: random.Random) -> list[Line]:
    """Looks like DNS tunnelling: many machine-made names below a few domains."""
    src, lines = _workstation(rng), []
    domains = [f"cdn{n}.example" for n in range(rng.randint(1, 5))]
    size, base32 = rng.randint(4, 16), rng.random() < 0.5
    for window in range(rng.randint(2, 4)):
        lines += _browse(rng, src, window)
        for _ in range(rng.randint(5, 40)):
            lines.append(_dns(_within(rng, window), src, f"{_random_name(rng, size, base32)}.{rng.choice(domains)}"))
    return lines


def forgotten_password(rng: random.Random) -> list[Line]:
    """Looks like password guessing: one person fails several times, then gets in."""
    src, user, host = _workstation(rng), rng.choice(_USERS), rng.choice(list(_HOSTS))
    moment, lines = rng.uniform(0, 100), _browse(rng, src, 0)
    for _ in range(rng.randint(2, 9)):
        lines.append(_login(moment, src, host, user, False))
        moment += rng.uniform(3, 20)
    return [*lines, _login(moment, src, host, user, True)]


def broken_job(rng: random.Random) -> list[Line]:
    """Looks like password guessing: a scheduled job keeps using an old password."""
    host, *targets = rng.sample(list(_HOSTS), rng.randint(2, 3))
    every, lines = rng.uniform(5, 60), []
    for step in range(int(WINDOW * rng.randint(2, 3) / every)):
        lines += [_login(step * every, _HOSTS[host], target, "svc.backup", False) for target in targets]
    return lines


def shared_gateway(rng: random.Random) -> list[Line]:
    """Looks like password spraying: many people log in from one address, some mistype."""
    src, users, lines = "10.10.2.60", rng.sample(_USERS, rng.randint(4, 12)), []
    mistakes = rng.uniform(0.1, 0.6)
    for window in range(rng.randint(2, 4)):
        for user in rng.sample(users, rng.randint(3, len(users))):
            moment, host = _within(rng, window, WINDOW - 40), rng.choice(list(_HOSTS))
            if rng.random() < mistakes:
                lines.append(_login(moment, src, host, user, False))
            lines.append(_login(moment + rng.uniform(5, 30), src, host, user, True))
    return lines


def admin_maintenance(rng: random.Random) -> list[Line]:
    """Looks like lateral movement: an administrator works on several servers, often from another server."""
    src, (jump, *hosts), lines = _workstation(rng), rng.sample(list(_HOSTS), rng.randint(4, 8)), []
    use_jump = rng.random() < 0.5
    for window in range(rng.randint(2, 4)):
        lines += _browse(rng, src, window)
        if use_jump:
            lines.append(_login(window * WINDOW, src, jump, "s.admin", True))
        origin = _HOSTS[jump] if use_jump else src
        for host in rng.sample(hosts, rng.randint(2, len(hosts))):
            moment = _within(rng, window, WINDOW - 10)
            lines.append(_packet(moment, origin, host, 22, True))
            if rng.random() < 0.1:
                lines.append(_login(moment + 1, origin, host, "s.admin", False))
            lines.append(_login(moment + 5, origin, host, "s.admin", True))
    return lines


def monitoring(rng: random.Random) -> list[Line]:
    """Looks like a scan: the monitoring server connects to every host, and a few ports are closed."""
    hosts = [host for host in _HOSTS if host != "siem-01"]
    ports, closed = rng.sample((22, 80, 443, 5432, 8000, 9100), rng.randint(1, 3)), rng.sample(hosts, rng.randint(0, 2))
    return [_packet(_within(rng, window), _HOSTS["siem-01"], host, port, host not in closed)
            for window in range(rng.randint(2, 4)) for host in hosts for port in ports]


def dns_tunnel(rng: random.Random) -> list[Line]:
    """T1071.004: data hidden in long random subdomains of one domain. Some tunnels are slow."""
    src, busy, lines = _workstation(rng), rng.randint(6, 80), []
    size, base32 = rng.randint(10, 31), rng.random() < 0.5
    for window in range(rng.randint(2, 4)):
        lines += _browse(rng, src, window)
        for _ in range(rng.randint(busy // 2, busy)):
            lines.append(_dns(_within(rng, window), src, f"{_random_name(rng, size, base32)}.tunnel.example"))
    return lines


def password_guessing(rng: random.Random) -> list[Line]:
    """T1110.001: a burst of failures for one account on one host."""
    src, user, host = _workstation(rng), rng.choice(_USERS), rng.choice(list(_HOSTS))
    lines = []
    for window in range(rng.randint(1, 3)):
        seconds = rng.uniform(20, 200)
        lines += [_login(_within(rng, window, seconds), src, host, user, False) for _ in range(rng.randint(5, 60))]
        if rng.random() < 0.5:
            lines += _browse(rng, src, window)
    return lines


def password_spraying(rng: random.Random) -> list[Line]:
    """T1110.003: one or two passwords for many accounts, fast or spread over the window."""
    src, hosts, lines = _workstation(rng), rng.sample(list(_HOSTS), rng.randint(1, 3)), []
    for window in range(rng.randint(1, 3)):
        seconds = rng.uniform(20, WINDOW - 1)
        for user in rng.sample(_USERS, rng.randint(4, 25)):
            lines += [_login(_within(rng, window, seconds), src, rng.choice(hosts), user, False)
                      for _ in range(rng.randint(1, 2))]
        if rng.random() < 0.3:
            lines.append(_login(_within(rng, window), src, rng.choice(hosts), rng.choice(_USERS), True))
    return lines


def lateral_movement(rng: random.Random) -> list[Line]:
    """T1021: probe remote-login ports, enter one host, then continue from that host."""
    src, user = _workstation(rng), rng.choice(_USERS)
    first, *others = rng.sample(list(_HOSTS), rng.randint(4, 7))
    lines = _browse(rng, src, 0)
    for host in (first, *others):
        for port in rng.sample((22, 445, 3389, 5985), rng.randint(1, 3)):
            lines.append(_packet(_within(rng, 0, 120), src, host, port, rng.random() < 0.4))
    lines += [_login(_within(rng, 0, 150), src, first, user, False) for _ in range(rng.randint(0, 3))]
    lines.append(_login(160, src, first, user, True))
    for number, host in enumerate(others):
        moment = 180 + number * rng.uniform(10, 80)
        lines.append(_packet(moment, _HOSTS[first], host, 22, True))
        lines += [_login(moment + 1, _HOSTS[first], host, user, False) for _ in range(rng.randint(0, 2))]
        lines.append(_login(moment + 5, _HOSTS[first], host, user, True))
    return lines


KINDS: dict[str, tuple[str, Callable[[random.Random], list[Line]]]] = {
    story.__name__: (label, story) for label, stories in (
        (BENIGN, (office_work, cdn_lookups, forgotten_password, broken_job, shared_gateway, admin_maintenance,
                  monitoring)),
        (MALICIOUS, (dns_tunnel, password_guessing, password_spraying, lateral_movement)))
    for story in stories}


# --- scenarios ---

def scenario_lines(kind: str, number: int, seed: int = SEED) -> list[Line]:
    """The log lines of one scenario. The same arguments always give the same lines."""
    return KINDS[kind][1](random.Random(f"{seed}/{kind}/{number}"))


def rows_from_lines(lines: list[Line]) -> tuple[FeatureRow, ...]:
    events: list[Event] = []
    for source in LogSource:
        result = collect([text for origin, text in lines if origin is source], source, Provenance.SYNTHETIC)
        if result.errors:
            raise ValueError(f"the generator wrote a line the {source.value} collector refuses: {result.errors[0]}")
        events += result.events
    return tuple(extract_features(events, WINDOW))


def build_dataset(per_kind: int = 30, seed: int = SEED) -> list[Scenario]:
    """`per_kind` different scenarios of every story."""
    return [Scenario(f"{kind}-{number:03d}", kind, label, rows_from_lines(scenario_lines(kind, number, seed)))
            for kind, (label, _) in KINDS.items() for number in range(per_kind)]


def split_scenarios(scenarios: list[Scenario], test_share: float = 0.3,
                    seed: int = SEED) -> tuple[list[Scenario], list[Scenario]]:
    """(train, test). A scenario is never divided, and every story appears in both parts."""
    if not 0 < test_share < 1:
        raise ValueError("test_share must be between 0 and 1")
    train, test = [], []
    for kind in dict.fromkeys(scenario.kind for scenario in scenarios):
        group = [scenario for scenario in scenarios if scenario.kind == kind]
        if len(group) < 2:
            raise ValueError(f"at least 2 scenarios of {kind} are needed to split them")
        random.Random(f"{seed}/{kind}").shuffle(group)
        size = min(max(1, round(len(group) * test_share)), len(group) - 1)
        test += group[:size]
        train += group[size:]
    return train, test
