"""Network logs (SRS M05-01): Suricata EVE JSON and UFW/iptables.

A MITRE hint is set only when the Suricata rule names the technique or a clear
category. One blocked packet is not a scan, so firewall lines get no hint.
"""
import base64
import json
import re
from datetime import datetime, timezone

from blue.collectors import syslog
from blue.collectors.common import valid_ip
from blue.inputs import asset_id_for_ip
from blue.schema import EventType

# Copies of raw traffic. They hold the exercise headers, also as base64 or cut in half.
_DUMPS = {"payload", "payload_printable", "packet", "http_request_body", "http_response_body",
          "http_request_body_printable", "http_response_body_printable"}
_TRAFFIC = {"dns", "flow", "http", "ssh", "tls"}
_TECHNIQUE = re.compile(r"T\d{4}(\.\d{3})?")
_CATEGORIES = {"Detection of a Network Scan": "T1046", "Web Application Attack": "T1190"}
_DETAILS = {   # (section of the record, field) -> attribute
    (None, "src_port"): "src_port", (None, "dest_port"): "dst_port", (None, "proto"): "protocol",
    (None, "app_proto"): "app_protocol", (None, "event_type"): "record_type",
    ("alert", "signature_id"): "signature_id", ("alert", "signature"): "signature",
    ("alert", "category"): "category", ("alert", "severity"): "severity", ("alert", "action"): "action",
    ("dns", "rrname"): "dns_query", ("dns", "rrtype"): "dns_type",
    ("http", "http_method"): "http_method", ("http", "hostname"): "http_host", ("http", "url"): "url",
    ("http", "http_user_agent"): "user_agent", ("http", "status"): "http_status", ("tls", "sni"): "tls_sni",
    ("flow", "bytes_toserver"): "bytes_to_server", ("flow", "bytes_toclient"): "bytes_to_client"}
_PACKET = re.compile(r"^(?P<prefix>.*?)\bIN=(?P<in>\S*) OUT=(?P<out>\S*) (?P<rest>.*)$")


def _take_dumps(value, found: list[str]) -> None:
    """Move every traffic copy out of the record, as readable text."""
    if isinstance(value, list):
        for item in value:
            _take_dumps(item, found)
    elif isinstance(value, dict):
        for key in list(value):
            if key not in _DUMPS:
                _take_dumps(value[key], found)
                continue
            text = str(value.pop(key))
            if not key.endswith("printable"):
                try:
                    text = base64.b64decode(text, validate=True).decode("utf-8", "replace")
                except ValueError:
                    pass
            found.append(text)


def read_eve(line: str) -> dict:
    """One EVE line as an object. It is cleaned as an object, because cleaning the text can break JSON.

    The traffic copies are kept apart only so that sanitize() can read the tags in them.
    """
    try:
        record = json.loads(line)
    except (ValueError, RecursionError):
        raise ValueError("not a JSON record") from None
    if not isinstance(record, dict) or not isinstance(record.get("event_type"), str):
        raise ValueError("not a Suricata EVE record")
    dumps: list[str] = []
    _take_dumps(record, dumps)
    return {"record": record, "dumps": dumps}


def _section(record: dict, name: str | None) -> dict:
    value = record if name is None else record.get(name)
    return value if isinstance(value, dict) else {}


def _alert_hint(alert: dict) -> str | None:
    metadata = alert.get("metadata")
    techniques = metadata.get("mitre_technique_id") if isinstance(metadata, dict) else None
    for technique in techniques if isinstance(techniques, list) else []:
        if _TECHNIQUE.fullmatch(str(technique)):
            return technique
    return _CATEGORIES.get(str(alert.get("category")))


def _dns(record: dict) -> dict:
    """Newer Suricata versions list the questions; older ones have them directly in "dns"."""
    dns = _section(record, "dns")
    questions = dns.get("queries") or dns.get("query")
    first = questions[0] if isinstance(questions, list) and questions else None
    return dns | first if isinstance(first, dict) else dns


def _suricata(record: dict) -> dict:
    kind = record["event_type"]
    record = record | {"dns": _dns(record)}
    src_ip, dst_ip = (valid_ip(str(record.get(name))) for name in ("src_ip", "dest_ip"))
    attributes = {}
    for (section, field), attribute in _DETAILS.items():
        value = _section(record, section).get(field)
        if isinstance(value, (str, int)):
            attributes[attribute] = str(value)
    sensor = record.get("host")
    return {"event_type": EventType.NETWORK_ALERT if kind == "alert"
            else EventType.NETWORK_TRAFFIC if kind in _TRAFFIC else EventType.OTHER,
            "hostname": sensor if isinstance(sensor, str) else None,
            # The asset in the traffic: the target, else the origin. The sensor is only the fallback.
            "host_id": asset_id_for_ip(dst_ip) or asset_id_for_ip(src_ip),
            "src_ip": src_ip, "dst_ip": dst_ip, "attributes": attributes,
            "mitre_hint": _alert_hint(_section(record, "alert")) if kind == "alert" else None}


def parse_suricata(cleaned):
    """Yield (line_number, fields, tags, error) for each cleaned EVE record."""
    for number, value, tags in cleaned:
        record = value["record"]
        try:
            when = datetime.fromisoformat(str(record.get("timestamp")))
            if when.tzinfo is None:
                raise ValueError("no time zone")
            when = when.astimezone(timezone.utc)
        except (ValueError, OverflowError) as exc:
            yield number, None, tags, f"bad timestamp: {exc}"
            continue
        # Always written again, so the layout does not show which records had a tag.
        raw_log = json.dumps(record, separators=(",", ":"), ensure_ascii=False)
        yield number, {"timestamp_utc": when, "raw_log": raw_log} | _suricata(record), tags, None


def _firewall(message: str) -> dict:
    match = _PACKET.match(message)
    if not match:
        return {}
    pairs: dict[str, str] = {}
    for key, value in re.findall(r"\b(SRC|DST|SPT|DPT|PROTO)=(\S+)", match["rest"]):
        pairs.setdefault(key, value)   # an ICMP error repeats the addresses of the packet it is about
    prefix = match["prefix"].upper()
    action = ("blocked" if any(word in prefix for word in ("BLOCK", "DROP", "REJECT", "DENY"))
              else "allowed" if "ALLOW" in prefix or "ACCEPT" in prefix else "logged")
    direction = "outbound" if not match["in"] else "forwarded" if match["out"] else "inbound"
    attributes = {"action": action, "direction": direction}
    attributes |= {name: pairs[key] for key, name in
                   (("SPT", "src_port"), ("DPT", "dst_port"), ("PROTO", "protocol")) if key in pairs}
    return {"event_type": EventType.OUTBOUND_CONNECTION if direction == "outbound"
            else EventType.NETWORK_TRAFFIC,
            "src_ip": valid_ip(pairs.get("SRC")), "dst_ip": valid_ip(pairs.get("DST")),
            "attributes": attributes}


def parse_firewall(cleaned, year: int | None, offset: timezone | None):
    """Firewall lines are kernel syslog lines, so the syslog parser reads their header."""
    for number, fields, tags, error in syslog.parse(cleaned, year, offset):
        if fields and fields["process"] == "kernel":
            fields |= _firewall(fields["raw_log"].partition(" kernel")[2])
        yield number, fields, tags, error
