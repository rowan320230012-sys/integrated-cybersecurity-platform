"""auditd records (the raw format of /var/log/audit/audit.log and `ausearch --raw`).

One action writes several records (SYSCALL, PATH, SOCKADDR...) with the same time
and serial number. They are joined into one event.
"""
import posixpath
import re
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv6Address

from blue.collectors.common import valid_ip
from blue.schema import EventType
from blue.sanitize import Tags

_LINE = re.compile(r"^(?:node=(?P<node>\S+) )?type=(?P<type>\w+) "
                   r"msg=audit\((?P<epoch>\d+\.\d+):(?P<serial>\d+)\):\s*(?P<body>.*)$")
_FIELD = re.compile(r"""([\w-]+)=("[^"]*"|'[^']*'|\S*)""")
_TEXT_FIELDS = {"comm", "exe", "name", "cwd", "acct", "cmd", "key", "proctitle"}
_CONNECT = {("c000003e", "42"), ("c00000b7", "203")}   # x86_64, arm64
_CRON = ("/etc/cron", "/var/spool/cron/")
_SYSTEMD = ("/etc/systemd/system/", "/etc/systemd/user/", "/lib/systemd/system/",
            "/usr/lib/systemd/system/")


def _fields(kind: str, body: str) -> dict[str, str]:
    """key=value pairs. auditd writes unsafe text as unquoted hex."""
    found: dict[str, str] = {}
    for key, value in _FIELD.findall(body.replace("\x1d", " ")):
        if value.startswith("'"):                        # msg='op=... acct="x"'
            found |= _fields(kind, value[1:-1])
            continue
        if value.startswith('"'):
            value = value[1:-1]
        elif key in _TEXT_FIELDS or (kind == "EXECVE" and re.fullmatch(r"a\d+", key)):
            if re.fullmatch(r"(?:[0-9A-Fa-f]{2})+", value):
                value = bytes.fromhex(value).decode("utf-8", "replace").replace("\0", " ")
        found[key] = value
    return found


def _socket_address(saddr: str) -> tuple[str, str] | None:
    """(ip, port) from the hex sockaddr. Local (unix) sockets give None."""
    try:
        data = bytes.fromhex(saddr)
    except ValueError:
        return None
    port = str(int.from_bytes(data[2:4], "big"))
    if data[:2] == b"\x02\x00" and len(data) >= 8:       # IPv4
        return str(IPv4Address(data[4:8])), port
    if data[:2] == b"\x0a\x00" and len(data) >= 24:      # IPv6
        return str(IPv6Address(data[8:24])), port
    return None


def _user(fields: dict) -> str | None:
    """The login name, when auditd recorded it (log_format = ENRICHED)."""
    name = fields.get("acct") or fields.get("AUID")
    return None if name in (None, "?", "unset", "(unknown)") else name


def _persistence(records: list[tuple[str, dict]]) -> dict | None:
    cwd = next((f.get("cwd", "") for k, f in records if k == "CWD"), "")
    key = next((f.get("key", "") for k, f in records if k == "SYSCALL"), "")
    changes = []
    for kind, fields in records:
        mode = fields.get("nametype", "")
        if kind != "PATH" or mode not in ("CREATE", "DELETE", "NORMAL"):
            continue
        # NORMAL alone may be a read; our watch rules (-p wa, key blue_*) mean a write.
        if mode == "NORMAL" and not key.startswith("blue_"):
            continue
        path = posixpath.normpath(posixpath.join(cwd, fields.get("name", "")))
        for prefixes, event_type, hint in ((_CRON, EventType.CRON_CHANGE, "T1053.003"),
                                           (_SYSTEMD, EventType.SYSTEMD_CHANGE, "T1543.002")):
            if path.startswith(prefixes):
                action = {"CREATE": "create", "DELETE": "delete", "NORMAL": "modify"}[mode]
                changes.append({"event_type": event_type, "attributes": {"path": path, "action": action},
                                "mitre_hint": None if mode == "DELETE" else hint})
    # A rename writes DELETE and CREATE records: report the new content first.
    changes.sort(key=lambda c: ("create", "modify", "delete").index(c["attributes"]["action"]))
    return changes[0] if changes else None


def _classify(records: list[tuple[str, dict]]) -> dict:
    by_type = {kind: fields for kind, fields in reversed(records)}
    syscall = by_type.get("SYSCALL", {})
    command = " ".join(v for k, v in by_type.get("EXECVE", {}).items() if re.fullmatch(r"a\d+", k))
    result: dict = {"event_type": EventType.OTHER, "attributes": {}}

    for kind in ("USER_LOGIN", "USER_AUTH", "USER_CMD"):
        if fields := by_type.get(kind):
            ok = fields.get("res") in ("success", "1", "yes")
            if kind == "USER_CMD":
                result = {"event_type": EventType.SUDO_COMMAND if ok else EventType.SUDO_FAILURE,
                          "attributes": {"command": fields.get("cmd", "")}}
            else:
                result = {"event_type": EventType.AUTH_SUCCESS if ok else EventType.AUTH_FAILURE,
                          "attributes": {}, "src_ip": valid_ip(fields.get("addr"))}
            result["user"], result["process"] = _user(fields), fields.get("exe")
            result["attributes"]["record_type"] = kind   # auth.log may report it too
            return result

    is_connect = (syscall.get("SYSCALL") == "connect" or syscall.get("syscall") == "connect"
                  or (syscall.get("arch"), syscall.get("syscall")) in _CONNECT)
    address = _socket_address(by_type.get("SOCKADDR", {}).get("saddr", ""))
    if is_connect and address:
        result = {"event_type": EventType.OUTBOUND_CONNECTION, "dst_ip": address[0],
                  "attributes": {"dst_port": address[1], "success": syscall.get("success", "?")}}
    elif change := _persistence(records):
        result = change
    elif command:
        result = {"event_type": EventType.PROCESS_EXECUTION, "attributes": {"command": command}}

    result["user"] = _user(syscall)
    result["process"] = syscall.get("exe") or syscall.get("comm")
    if "auid" in syscall:
        result["attributes"]["auid"] = syscall["auid"]
    if syscall.get("key", "(null)") != "(null)":
        result["attributes"]["audit_key"] = syscall["key"]
    return result


def parse(cleaned):
    """Yield (line_number, fields, tags, error), one per audit event."""
    groups: dict[tuple, dict] = {}
    for number, line, tags in cleaned:
        match = _LINE.match(line)
        if not match:
            yield number, None, tags, "not an auditd record"
            continue
        key = (match["node"], match["epoch"], match["serial"])
        group = groups.setdefault(key, {"number": number, "lines": [], "records": [], "tags": []})
        group["lines"].append(line)
        group["tags"].append(tags)
        if match["type"] != "EOE":
            group["records"].append((match["type"], _fields(match["type"], match["body"])))

    for (node, epoch, _), group in groups.items():
        tags = Tags(tuple(dict.fromkeys(r for t in group["tags"] for r in t.run_ids)),
                    tuple(dict.fromkeys(s for t in group["tags"] for s in t.stages)))
        try:
            when = datetime.fromtimestamp(float(epoch), timezone.utc)
        except (ValueError, OverflowError, OSError):
            yield group["number"], None, tags, "bad timestamp"
            continue
        fields = {"timestamp_utc": when, "raw_log": "\n".join(group["lines"]), "hostname": node}
        fields |= _classify(group["records"])
        yield group["number"], fields, tags, None
