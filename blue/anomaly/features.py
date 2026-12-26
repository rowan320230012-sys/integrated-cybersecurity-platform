"""Turn normalized events into numbers for the ML anomaly detector (SRS M06-02).

One row describes what one source address did in one time window. The model gets
only the numbers named in FEATURE_NAMES: never log text, user names, addresses,
timestamps or exercise tags (SRS DEP-02).
"""
import math
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network

from blue.inputs import asset_id_for_ip
from blue.schema import Event, EventType, Provenance

FEATURE_NAMES = (
    # DNS tunnelling (T1071.004)
    "dns_unique_names",            # different names asked for
    "dns_entropy_mean",            # randomness of the subdomain text, bits per character
    "dns_entropy_max",
    "dns_subdomain_length_max",
    "dns_subdomains_per_domain_max",
    # Lateral movement
    "lat_targets",                 # different internal hosts contacted
    "lat_admin_targets",           # ... on remote administration ports, or by login
    "lat_login_targets",           # hosts it logged in to successfully
    "lat_users",                   # different accounts tried
    "lat_auth_failures",
    "lat_blocked_connections",     # different (host, port) pairs the firewall or IPS stopped
    "lat_source_was_target",       # 1 if someone logged in to this source shortly before
    "lat_new_targets",             # hosts this source never contacted in earlier windows
    "auth_failure_burst",          # most failed logins inside any BURST_SECONDS
)
BURST_SECONDS = 60
# "example.com.eg" is one registered domain. This short list is not the full Public Suffix List.
_SECOND_LEVEL = {"ac", "co", "com", "edu", "gov", "mil", "net", "org"}
_EGYPT = {"eun", "info", "name", "sci", "tv"}
ADMIN_PORTS = {"22", "23", "135", "139", "445", "3389", "5900", "5985", "5986"}
# Listed by hand: ipaddress.is_private also covers documentation ranges used for "outside".
_INTERNAL = tuple(ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))
_CONNECTIONS = {EventType.NETWORK_TRAFFIC, EventType.NETWORK_ALERT, EventType.OUTBOUND_CONNECTION}
_LOGINS = {EventType.AUTH_SUCCESS, EventType.AUTH_FAILURE}


@dataclass(frozen=True)
class FeatureRow:
    src_ip: str                    # for the alert and its explanation, not for the model
    window_start: datetime
    provenance: Provenance
    values: dict[str, float]

    def vector(self) -> list[float]:
        """The model input, always in the order of FEATURE_NAMES."""
        return [self.values[name] for name in FEATURE_NAMES]


def entropy(text: str) -> float:
    """Shannon entropy in bits per character. "aaaa" is 0, random text is high."""
    total = len(text)
    return -sum(n / total * math.log2(n / total) for n in Counter(text).values()) if total else 0.0


def split_name(name: str) -> tuple[str, str]:
    """(subdomain text without dots, registered parent domain)."""
    labels = name.lower().rstrip(".").split(".")
    size = 2
    if len(labels) > 2 and len(labels[-1]) == 2 and (
            labels[-2] in _SECOND_LEVEL or labels[-1] == "eg" and labels[-2] in _EGYPT):
        size = 3
    return "".join(labels[:-size]), ".".join(labels[-size:])


def _dns_features(events: list[Event]) -> dict[str, float]:
    names = set()
    for event in events:
        name = event.attributes.get("dns_query", "").lower().rstrip(".")
        # Reverse lookups look random but are normal.
        if name and not name.endswith(".arpa"):
            names.add(name)
    parts = [split_name(name) for name in names]
    scores = [entropy(sub) for sub, _ in parts if sub]
    per_domain = Counter(parent for sub, parent in parts if sub)
    return {
        "dns_unique_names": len(names),
        "dns_entropy_mean": sum(scores) / len(scores) if scores else 0.0,
        "dns_entropy_max": max(scores, default=0.0),
        "dns_subdomain_length_max": max((len(sub) for sub, _ in parts), default=0),
        "dns_subdomains_per_domain_max": max(per_domain.values(), default=0),
    }


def _internal(address) -> bool:
    return any(address in network for network in _INTERNAL)


def _login_target(event: Event) -> str | None:
    """The host that was logged in to is the one that wrote the log."""
    return str(event.host_id) if event.host_id else event.hostname


def _failures(events: list[Event]) -> list[datetime]:
    """One time per failed login, without counting the same login from two logs.

    auth.log, syslog and auditd can each report a failure. For every host only the
    log with the most failures is used; different hosts are added together.
    """
    hosts: dict[str | None, dict[tuple, list[datetime]]] = {}
    for event in events:
        if event.event_type is EventType.AUTH_FAILURE:
            repeat = event.attributes.get("repeat_count", "1")
            channel = (event.source, event.attributes.get("record_type"))
            times = hosts.setdefault(_login_target(event), {}).setdefault(channel, [])
            times += [event.timestamp_utc] * (min(int(repeat), 10_000) if repeat.isdecimal() else 1)
    best = {host: max(channels.values(), key=len) for host, channels in hosts.items()}
    # A log without a host name (auditd without node=) may describe any of the named hosts.
    unnamed = best.pop(None, [])
    named = [time for times in best.values() for time in times]
    return max(named, unnamed, key=len)


def _burst(times: list[datetime], start: datetime) -> int:
    """Most failures in any BURST_SECONDS that end inside the window starting at `start`."""
    times = sorted(times)
    width = timedelta(seconds=BURST_SECONDS)
    first = best = 0
    for last, end in enumerate(times):
        while end - times[first] >= width:
            first += 1
        if end >= start:
            best = max(best, last - first + 1)
    return best


def _lateral_features(events: list[Event]) -> tuple[dict[str, float], set[str]]:
    """The counts, and the hosts contacted (to find first-seen ones)."""
    targets, admin, logins, users, blocked = set(), set(), set(), set(), set()
    for event in events:
        if event.event_type in _LOGINS:
            if event.user:
                users.add(event.user)
            if target := _login_target(event):
                targets.add(target)
                admin.add(target)
                if event.event_type is EventType.AUTH_SUCCESS:
                    logins.add(target)
        elif event.event_type in _CONNECTIONS and event.dst_ip and _internal(event.dst_ip):
            port = event.attributes.get("dst_port")
            if port == "53":       # asking the DNS server is not movement
                continue
            target = str(asset_id_for_ip(str(event.dst_ip)) or event.dst_ip)
            targets.add(target)
            if port in ADMIN_PORTS:
                admin.add(target)
            if event.attributes.get("action") == "blocked":
                blocked.add((target, port))
    return {
        "lat_targets": len(targets),
        "lat_admin_targets": len(admin),
        "lat_login_targets": len(logins),
        "lat_users": len(users),
        "lat_blocked_connections": len(blocked),
    }, targets


def extract_features(events: Iterable[Event], window_seconds: int = 300) -> list[FeatureRow]:
    """One row per (provenance, source address, time window). Lab and synthetic never mix."""
    if window_seconds < 1:
        raise ValueError("window_seconds must be at least 1")
    events = list(events)
    groups: dict[tuple, list[Event]] = {}
    for event in events:
        src = event.src_ip
        if src is None or src.is_loopback:
            continue
        # A DNS answer travels from port 53 back to the client; it is not the server's own query.
        if "dns_query" in event.attributes and event.attributes.get("src_port") == "53":
            continue
        start = int(event.timestamp_utc.timestamp()) // window_seconds * window_seconds
        groups.setdefault((event.provenance, str(src), start), []).append(event)

    logins = [e for e in events if e.event_type is EventType.AUTH_SUCCESS and e.src_ip]
    rows = []
    seen: dict[tuple, set[str]] = {}               # hosts contacted in earlier windows
    earlier: dict[tuple, list[datetime]] = {}      # failures of the previous window
    for (provenance, src, start), group in sorted(groups.items(), key=lambda g: (g[0][2], g[0][1], g[0][0])):
        window_start = datetime.fromtimestamp(start, timezone.utc)
        own = asset_id_for_ip(src)
        last = max(e.timestamp_utc for e in group)
        was_target = own is not None and any(
            e.host_id == own and e.provenance == provenance and e.src_ip != ip_address(src)
            and window_start - timedelta(seconds=window_seconds) <= e.timestamp_utc <= last
            for e in logins)
        lateral, targets = _lateral_features(group)
        values = _dns_features(group) | lateral
        values["lat_source_was_target"] = int(was_target)
        key = (provenance, src)
        values["lat_new_targets"] = len(targets - seen.setdefault(key, set()))
        seen[key] |= targets
        failures = _failures(group)
        values["lat_auth_failures"] = len(failures)
        # A burst can start in the previous window.
        values["auth_failure_burst"] = _burst(earlier.get(key, []) + failures, window_start)
        earlier[key] = failures
        rows.append(FeatureRow(src, window_start, provenance,
                               {name: float(values[name]) for name in FEATURE_NAMES}))
    return rows
