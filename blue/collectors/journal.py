"""systemd journal entries (`journalctl -o json`). Kali Linux keeps its logs here and has no auth.log or syslog file.

An entry becomes the same line that a syslog file would hold, so the syslog and firewall rules read it.
"""
import json
import re
from datetime import datetime, timedelta, timezone

# A test event carries the field SYNTHETIC=1, so it can never be taken for a real one.
SYNTHETIC_FIELD = "SYNTHETIC"
_SECRET = re.compile(r"(?i)(--?(?:password|passwd|secret|token|api[-_]?key)[= ]"
                     r"|\b\w*(?:password|passwd|secret|token|api_?key)=)(?:'[^']*'|\"[^\"]*\"|\S+)")


def _text(value) -> str:
    """journalctl writes text that is not plain UTF-8 as a list of byte numbers, and a repeated field as a list."""
    if isinstance(value, list) and value:
        return bytes(value).decode("utf-8", "replace") if all(isinstance(v, int) for v in value) else _text(value[0])
    return value if isinstance(value, str) else ""


def read_entry(line: str) -> tuple[str, bool]:
    """(the entry as a syslog line, is it a marked test event). Passwords in commands are masked."""
    try:
        entry = json.loads(line)
        micros = int(entry["__REALTIME_TIMESTAMP"])
        when = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=micros)
        message = " ".join(_text(entry.get("MESSAGE")).split("\n"))
        name = _text(entry.get("SYSLOG_IDENTIFIER")) or _text(entry.get("_COMM")) or "unknown"
        host = _text(entry.get("_HOSTNAME")) or "unknown"
        pid = _text(entry.get("_PID"))
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
        raise ValueError("not a journal entry in JSON") from None
    host = re.sub(r"\s+", "_", host)
    name = re.sub(r"[\s:\[\]]+", "_", name)
    return (f"{when:%Y-%m-%dT%H:%M:%S.%fZ} {host} {name}{f'[{pid}]' if pid.isdecimal() else ''}: "
            + _SECRET.sub(r"\1***", message)), SYNTHETIC_FIELD in entry
