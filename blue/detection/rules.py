"""The three rules. Each one picks its evidence from the events and says how to explain a match.

A rule turns events into Signals. The engine raises an alert when one key (for example a source
address) has enough DIFFERENT values (for example user names) inside the time window.
"""
import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address

from blue.detection.config import Config


@dataclass(frozen=True)
class Seen:
    """One normalized event, ready for the rules."""

    time: datetime
    event: dict                      # as the collector returned it
    windows_id: int | None = None    # only for Windows events
    windows_data: dict | None = None


@dataclass(frozen=True)
class Signal:
    key: tuple                       # what the events have in common
    value: str                       # what is counted, once per different value
    events: tuple[Seen, ...]
    fact: str                        # one line of evidence

    @property
    def time(self) -> datetime:
        return self.events[-1].time


@dataclass(frozen=True)
class Rule:
    name: str
    technique: str
    find: Callable[[Iterable[Seen], Config], tuple[list[Signal], int]]   # signals, events looked at
    limits: Callable[[Config], tuple[int, int]]                          # window in seconds, threshold
    reason: Callable[[tuple, list[str]], str]                            # from the key and the values
    needs: str


def _account(name: str | None) -> str:
    """One spelling per person: s.hr, S.HR and s.hr@paylab.test are the same."""
    return (name or "").rsplit("\\", 1)[-1].split("@", 1)[0].strip().lower()


# --- Kerberoasting ---

_ENCRYPTION = {0x1: "DES-CBC-CRC", 0x3: "DES-CBC-MD5", 0x17: "RC4-HMAC", 0x18: "RC4-HMAC-EXP"}


def _kerberoasting(seen: Iterable[Seen], config: Config) -> tuple[list[Signal], int]:
    """The Windows collector gives the hint only to granted RC4/DES tickets of normal accounts,
    not to krbtgt or computer accounts."""
    signals, checked = [], 0
    for item in seen:
        if item.windows_id != 4769:
            continue
        checked += 1
        service = _account(item.windows_data.get("ServiceName"))
        if item.event["mitre_hint"] != "T1558.003" or service in config.kerberoast_ignore_services:
            continue
        try:
            code = int(item.windows_data.get("TicketEncryptionType", ""), 16)
        except ValueError:
            continue
        if code not in _ENCRYPTION:
            continue
        user, source = _account(item.event["user"]) or "unknown", item.event["src_ip"] or "unknown"
        signals.append(Signal((user, source), service, (item,),
                              f"{user} from {source} got a {_ENCRYPTION[code]} (0x{code:x}) ticket for {service}"))
    return signals, checked


# --- Password spraying ---

def _password_spraying(seen: Iterable[Seen], config: Config) -> tuple[list[Signal], int]:
    signals, checked = [], 0
    for item in seen:
        kind = item.event.get("event_type")
        failed = item.windows_id == 4625 or kind == "auth_failure"
        checked += failed or item.windows_id == 4624 or kind == "auth_success"
        source, user = item.event["src_ip"], _account(item.event["user"])
        if not failed or not source or not user or source in config.spray_ignore_sources:
            continue
        host = item.event["host_id"] or item.event.get("hostname") or "unknown host"
        # 127.0.0.1 is a different computer in every log
        key = (source, host) if ip_address(source).is_loopback else (source,)
        signals.append(Signal(key, user, (item,), f"failed logon as {user} from {source} on "
                              f"{item.event.get('hostname') or host}"))
    return signals, checked


# --- ARP spoofing ---

_ARPWATCH = re.compile(r"arpwatch(?:\[\d+\])?: (?:changed ethernet address|flip flop) "
                       r"(\S+) ([0-9a-f:]+) \(([0-9a-f:]+)\)", re.IGNORECASE)


def _mac(text) -> str | None:
    parts = str(text).lower().split(":")   # arpwatch writes 2:0:0:0:0:1
    if len(parts) != 6 or not all(re.fullmatch(r"[0-9a-f]{1,2}", p) for p in parts):
        return None
    return ":".join(p.zfill(2) for p in parts)


def arp_claims(event: dict) -> list[tuple[str, str | None]]:
    """(address, MAC) pairs of an event. The last one is current; arpwatch also names the MAC before it.
    The collectors keep them only in raw_log."""
    if (event.get("attributes") or {}).get("record_type") == "arp":   # Suricata
        try:
            arp = json.loads(event["raw_log"])["arp"]
            return [(str(arp["src_ip"]), _mac(arp["src_mac"]))]
        except (ValueError, KeyError, TypeError):
            return []
    if event.get("process") == "arpwatch" and (match := _ARPWATCH.search(event["raw_log"])):
        return [(match[1], _mac(match[3])), (match[1], _mac(match[2]))]
    return []


def _arp_spoofing(seen: Iterable[Seen], config: Config) -> tuple[list[Signal], int]:
    """An address that jumps between two MACs: the real owner and somebody else both claim it."""
    signals, checked = [], 0
    last: dict[str, tuple[str, Seen]] = {}
    for item in seen:
        claims = arp_claims(item.event)
        checked += bool(claims)
        for number, (address, mac) in enumerate(claims, 1):
            if number < len(claims) and address in last:
                continue   # the older MAC is the past, not a new claim: use it only if we know nothing yet
            try:
                usable = not ip_address(address).is_unspecified   # 0.0.0.0 only asks if an address is free
            except ValueError:
                continue
            if not usable or not mac or address in config.arp_ignore_ips:
                continue
            before = last.get(address)
            last[address] = (mac, item)
            if before and before[0] != mac:
                events = (item,) if before[1] is item else (before[1], item)
                signals.append(Signal((address,), f"change {len(signals)}", events,
                                      f"{address} moved from {before[0]} to {mac}"))
    return signals, checked


RULES = (
    Rule("kerberoasting", "T1558.003", _kerberoasting,
         lambda c: (c.kerberoast_window_sec, c.kerberoast_min_services),
         lambda key, values: f"{key[0]} from {key[1]} requested weakly encrypted (RC4/DES) Kerberos tickets for "
                             f"{len(values)} service account(s): {', '.join(values)}. Such tickets can be "
                             "cracked offline to get the service password.",
         "Windows event 4769"),
    Rule("password_spraying", "T1110.003", _password_spraying,
         lambda c: (c.spray_window_sec, c.spray_min_users),
         lambda key, values: f"{key[0]} failed to log on as {len(values)} different users: {', '.join(values)}. "
                             "Trying a few passwords on many accounts avoids account lockout.",
         "logon events with a source address"),
    Rule("arp_spoofing", "T1557.002", _arp_spoofing,
         lambda c: (c.arp_window_sec, c.arp_min_changes),
         lambda key, values: f"{key[0]} changed its MAC address {len(values)} times. Two devices claim the same "
                             "address, so one of them may be intercepting its traffic.",
         "Suricata ARP records or arpwatch lines"),
)
