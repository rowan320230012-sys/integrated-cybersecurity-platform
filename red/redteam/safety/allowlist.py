"""
M04-01 — Hard-Coded Target Allowlist Guardrail  [P0 — build this first].

This is the single most important safety control in the whole engine. The SRS
(CNC 418, section 6 "Strict Ethical & Operational Guardrails") says:

    "Your HTTP/proxy transport layer must implement a hard-coded Target Allowlist
     (restricted to localhost, 127.0.0.1, or designated lab subnets). Scanning or
     attacking unauthorized university or public internet infrastructure results in
     immediate project failure and disciplinary action."

Design decisions (defend these in the oral exam):

1. HARD-CODED, not configurable from a file or environment variable. If the allowlist
   could be loosened by untrusted input (an env var, a CLI flag, a config file an
   attacker could edit), it would not be a guardrail. The allowed ranges live in this
   module as constants. Loosening them requires editing and re-reviewing this file.

2. CHECK HAPPENS BEFORE THE SOCKET OPENS. We resolve the hostname to IP addresses with
   getaddrinfo and verify EVERY resolved address is inside an allowed network. Checking
   only the text of the hostname is not enough: an attacker-controlled DNS name could
   resolve to a public IP (a "DNS rebinding" trick). We therefore check the resolved
   IPs, and we FAIL CLOSED — if a name cannot be resolved, or resolves to anything
   outside the allowlist, the request is blocked.

3. DENY BY DEFAULT. Anything not explicitly allowed is blocked.

The allowed scope matches the fictional lab in the M01 handoff (all assets live in
10.10.0.0/16) plus the local loopback where our own Docker lab targets run.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

# ---------------------------------------------------------------------------
# THE ALLOWLIST (hard-coded). Editing these constants is the ONLY way to change
# what the engine is permitted to touch, and every edit must be code-reviewed.
# ---------------------------------------------------------------------------

# IP ranges the engine may connect to.
_ALLOWED_NETWORKS: tuple[ipaddress._BaseNetwork, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),      # IPv4 loopback (our Docker lab targets)
    ipaddress.ip_network("::1/128"),          # IPv6 loopback
    ipaddress.ip_network("10.10.0.0/16"),     # the designated synthetic lab subnet
)

# Bare hostnames that are allowed (they must still resolve to an allowed IP).
_ALLOWED_HOSTNAMES: frozenset[str] = frozenset({"localhost"})

# Hostnames used by the synthetic lab that do not have real DNS records. We map
# them to their documented lab IPs so the engine can reason about them offline
# without ever querying external DNS. (The IP is still checked against the ranges.)
_LAB_STATIC_HOSTS: dict[str, str] = {
    "fw-edge-01": "10.10.0.1",
    "web-portal-01": "10.10.0.11",
    "payments-api-01": "10.10.1.12",
    "mobile-api-01": "10.10.0.13",
    "support-bot-01": "10.10.0.14",
    "dc-01": "10.10.1.10",
    "app-linux-01": "10.10.1.21",
    "db-linux-01": "10.10.1.22",
    "file-srv-01": "10.10.1.30",
    "hr-portal-01": "10.10.2.40",
    "siem-01": "10.10.3.5",
    "dev-wiki-01": "10.10.2.50",
}


class AllowlistViolation(Exception):
    """Raised when a target is outside the hard-coded allowlist. Never caught-and-ignored."""


@dataclass(frozen=True)
class AllowlistDecision:
    allowed: bool
    host: str
    resolved_ips: tuple[str, ...]
    reason: str


def _ip_in_allowlist(ip_text: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    return any(ip in net for net in _ALLOWED_NETWORKS)


def _resolve(host: str) -> tuple[str, ...]:
    """Resolve a hostname to all its IPs. Lab static hosts resolve without real DNS.

    Returns an empty tuple when the name cannot be resolved (caller fails closed).
    """
    host_l = host.lower()
    if host_l in _LAB_STATIC_HOSTS:
        return (_LAB_STATIC_HOSTS[host_l],)
    # IP literal? Return it directly, no DNS.
    try:
        ipaddress.ip_address(host)
        return (host,)
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError, OSError):
        return ()
    ips = []
    for info in infos:
        sockaddr = info[4]
        ips.append(sockaddr[0])
    # de-duplicate, keep order
    seen: set[str] = set()
    uniq = []
    for ip in ips:
        if ip not in seen:
            seen.add(ip)
            uniq.append(ip)
    return tuple(uniq)


def check_host(host: str) -> AllowlistDecision:
    """Decide whether a hostname/IP is allowed. Does NOT raise — returns a decision."""
    if not host:
        return AllowlistDecision(False, host, (), "empty host")

    host = host.strip()
    # Strip IPv6 brackets like [::1]
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]

    host_l = host.lower()
    is_named_allowed = host_l in _ALLOWED_HOSTNAMES or host_l in _LAB_STATIC_HOSTS

    resolved = _resolve(host)
    if not resolved:
        return AllowlistDecision(
            False, host, (), f"host '{host}' could not be resolved (fail-closed)"
        )

    outside = [ip for ip in resolved if not _ip_in_allowlist(ip)]
    if outside:
        return AllowlistDecision(
            False,
            host,
            resolved,
            f"host '{host}' resolves to non-allowlisted IP(s): {', '.join(outside)}",
        )

    note = "allowed by explicit hostname" if is_named_allowed else "allowed by IP range"
    return AllowlistDecision(True, host, resolved, note)


def assert_url_allowed(url: str) -> AllowlistDecision:
    """Raise AllowlistViolation unless the URL's host is inside the allowlist.

    This is the choke point every outbound request passes through.
    """
    parts = urlsplit(url if "://" in url else "http://" + url)
    host = parts.hostname
    if host is None:
        raise AllowlistViolation(f"no host found in URL: {url!r}")
    decision = check_host(host)
    if not decision.allowed:
        raise AllowlistViolation(
            f"BLOCKED by hard-coded allowlist: {decision.reason}. URL={url!r}"
        )
    return decision


def describe_allowlist() -> dict:
    """Human-readable summary, used by the console banner and the report."""
    return {
        "allowed_networks": [str(n) for n in _ALLOWED_NETWORKS],
        "allowed_hostnames": sorted(_ALLOWED_HOSTNAMES),
        "lab_static_hosts": dict(sorted(_LAB_STATIC_HOSTS.items())),
        "policy": "deny-by-default; hostnames resolved and every IP checked before connect",
    }
