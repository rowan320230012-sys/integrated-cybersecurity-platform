"""auth.log and syslog lines (both use the syslog format).

MITRE hints are set only where the line itself shows the technique's artifact.
A single failed login is not password spraying, so it gets no hint; the
correlation rules decide that later.
"""
import re
from datetime import datetime, timezone

from blue.collectors.common import valid_ip
from blue.schema import EventType

_HEADER = re.compile(
    r"^(?:<\d{1,3}>)?"
    r"(?P<time>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?"
    r"|[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d)"
    r" (?P<host>\S+) (?P<process>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:(?P<message>.*)$")
_REPEATED = re.compile(r"^message repeated (\d+) times: \[ ?(.*)\]$")
# The user name is chosen by the attacker. The greedy ".*" and the "$" anchor make
# sure the address is the LAST "from ... port ...", the one sshd itself wrote.
_SSH = re.compile(
    r"^(?P<result>Failed|Accepted) (?P<method>\S+) for (?P<invalid>invalid user )?"
    r"(?P<user>.*) from (?P<ip>\S+) port (?P<port>\d+) ssh2(?::(?: .*)?)?$")
_CRON_RUN = re.compile(r"^\((?P<user>[^)]+)\) CMD \((?P<command>.*)\)$")
_CRONTAB = re.compile(r"^\((?P<user>[^)]+)\) (?P<action>REPLACE|DELETE) \((?P<target>[^)]+)\)$")
_STARTED = re.compile(r"^Started (?P<unit>\S+\.(?:service|timer))\b")
_FIREWALL = re.compile(r"\bIN=(?P<in>\S*) OUT=(?P<out>\S*) ")


def _timestamp(text: str, year: int | None, offset: timezone | None) -> datetime:
    if text[0].isdigit():
        when = datetime.fromisoformat(text.replace("Z", "+00:00"))
    else:
        if year is None:
            raise ValueError("this timestamp has no year: give --year")
        when = datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")
    if when.tzinfo is None:
        if offset is None:
            raise ValueError("this timestamp has no time zone: give --utc-offset")
        when = when.replace(tzinfo=offset)
    return when.astimezone(timezone.utc)


def _sshd(message: str) -> dict:
    attributes = {}
    if repeated := _REPEATED.match(message):
        attributes["repeat_count"], message = repeated[1], repeated[2]
    match = _SSH.match(message)
    if not match:
        return {}
    attributes |= {"auth_method": match["method"], "src_port": match["port"]}
    if match["invalid"]:
        attributes["invalid_user"] = "true"
    kind = EventType.AUTH_SUCCESS if match["result"] == "Accepted" else EventType.AUTH_FAILURE
    return {"event_type": kind, "user": match["user"], "src_ip": valid_ip(match["ip"]),
            "attributes": attributes}


def _sudo(message: str) -> dict:
    user, separator, rest = message.partition(" : ")
    head, found, command = rest.partition("COMMAND=")
    if not separator or not found:
        return {}
    attributes = {"command": command}
    for part in head.split(" ; "):
        key, equals, value = part.strip(" ;").partition("=")
        if equals and key in ("TTY", "PWD", "USER"):
            attributes["target_user" if key == "USER" else key.lower()] = value
    # Decided from the text BEFORE the command, which the user cannot write.
    reason = head.split(" ; ")[0]
    if "NOT in sudoers" in reason or "not allowed" in reason:
        kind, hint = EventType.SUDO_DENIED, "T1548.003"
    elif "incorrect password" in reason or "password is required" in reason:   # the command did not run
        kind, hint = EventType.SUDO_FAILURE, None
    else:
        kind, hint = EventType.SUDO_COMMAND, None
    return {"event_type": kind, "user": user, "mitre_hint": hint, "attributes": attributes}


def _firewall(message: str) -> dict:
    """Kernel firewall log (UFW / iptables LOG): outbound has OUT= but an empty IN=."""
    match = _FIREWALL.search(message)
    if not match or match["in"] or not match["out"]:
        return {}
    pairs = dict(re.findall(r"\b(SRC|DST|DPT|PROTO)=(\S+)", message))
    action = "blocked" if "BLOCK" in message else "allowed" if "ALLOW" in message else "logged"
    attributes = {"action": action}
    attributes |= {name: pairs[key] for key, name in (("DPT", "dst_port"), ("PROTO", "protocol"))
                   if key in pairs}
    return {"event_type": EventType.OUTBOUND_CONNECTION, "src_ip": valid_ip(pairs.get("SRC")),
            "dst_ip": valid_ip(pairs.get("DST")), "attributes": attributes}


def _classify(process: str, message: str) -> dict:
    name = process.lower()
    if name in ("sshd", "sshd-session"):
        return _sshd(message)
    if name == "sudo":
        return _sudo(message)
    if name == "cron" and (match := _CRON_RUN.match(message)):
        return {"event_type": EventType.CRON_EXECUTION, "user": match["user"],
                "attributes": {"command": match["command"]}}
    if name == "crontab" and (match := _CRONTAB.match(message)):
        return {"event_type": EventType.CRON_CHANGE, "user": match["user"],
                "mitre_hint": "T1053.003" if match["action"] == "REPLACE" else None,
                "attributes": {"action": match["action"].lower(), "target": match["target"]}}
    if name == "systemd" and (match := _STARTED.match(message)):
        return {"event_type": EventType.SERVICE_START, "attributes": {"unit": match["unit"]}}
    if name == "kernel":
        return _firewall(message)
    return {}


def parse(cleaned, year: int | None, offset: timezone | None):
    """Yield (line_number, fields, tags, error) for each cleaned line."""
    for number, line, tags in cleaned:
        header = _HEADER.match(line)
        if not header:
            yield number, None, tags, "not a syslog line"
            continue
        try:
            when = _timestamp(header["time"], year, offset)
        except (ValueError, OverflowError) as exc:
            yield number, None, tags, f"bad timestamp: {exc}"
            continue
        fields = {"event_type": EventType.OTHER, "timestamp_utc": when, "raw_log": line,
                  "hostname": header["host"], "process": header["process"]}
        fields |= _classify(header["process"], header["message"].strip())
        yield number, fields, tags, None
