
"""Turn a parsed Windows event into the common Blue event (the fields of M05-04).

mitre_hint names the technique an event is RELEVANT to. It is not an alert: one failed logon gets
T1110 even if somebody only mistyped a password. Deciding is the job of M06.
"""
import ipaddress
import re
from collections.abc import Mapping
from datetime import datetime, timezone

from blue.schema import YEARS
from blue.windows_collector.parser import WindowsEvent

FIELDS = ("timestamp_utc", "src_ip", "dst_ip", "host_id", "user", "process", "mitre_hint", "raw_log")

SECURITY = "Microsoft-Windows-Security-Auditing"
SYSMON = "Microsoft-Windows-Sysmon"
WMI = "Microsoft-Windows-WMI-Activity"

SUPPORTED = {
    SECURITY: (4624, 4625, 4657, 4688, 4769),
    SYSMON: (13, 19, 20, 21),
    WMI: (5861,),
}

_WEAK_TICKETS = {0x1, 0x3, 0x17, 0x18}
_VALUE_DELETED = "%%1906"

_RUN_KEY = re.compile(
    r"\\(CurrentVersion|Policies\\Explorer)\\Run(Once(Ex)?)?(?![\w])",
    re.IGNORECASE,
)

_PERSISTENCE_KEYS = (
    (_RUN_KEY, "T1547.001"),
    (re.compile(r"\\CurrentVersion\\Winlogon\\(Shell|Userinit)$", re.IGNORECASE), "T1547.004"),
    (re.compile(r"\\Image File Execution Options\\[^\\]+\\Debugger$", re.IGNORECASE), "T1546.012"),
    (
        re.compile(
            r"\\(CurrentControlSet|ControlSet\d{3})\\Services\\[^\\]+\\(ImagePath|Parameters\\ServiceDll)$",
            re.IGNORECASE,
        ),
        "T1543.003",
    ),
)

_PROGRAMS = {
    "powershell.exe": "T1059.001",
    "pwsh.exe": "T1059.001",
    "cmd.exe": "T1059.003",
    "wmic.exe": "T1047",
}


def _value(event: WindowsEvent, name: str) -> str | None:
    """Windows writes '-' for an empty field."""
    value = event.data.get(name, "")
    return None if value in ("", "-") else value


def _utc(text: str) -> str:
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        raise ValueError(f"bad SystemTime: {text!r}") from None

    if moment.tzinfo is None:
        raise ValueError(f"SystemTime has no time zone: {text!r}")

    if moment.year not in YEARS:   # Windows writes 1601 for a time that was never set
        raise ValueError(f"SystemTime is not believable: {text!r}")

    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _ip(text: str | None) -> str | None:
    try:
        address = ipaddress.ip_address(text or "")
    except ValueError:
        return None

    # Domain controllers log IPv4 clients as ::ffff:10.0.0.1
    return str(getattr(address, "ipv4_mapped", None) or address)


def _file_name(path: str | None) -> str:
    return (path or "").rsplit("\\", 1)[-1].lower()


def _registry_hint(path: str) -> str | None:
    return next(
        (technique for pattern, technique in _PERSISTENCE_KEYS if pattern.search(path)),
        None,
    )


def _ticket_hint(event: WindowsEvent) -> str | None:
    """Kerberoasting asks for a weakly encrypted ticket of a service that runs as a normal account."""
    service = (_value(event, "ServiceName") or "").lower()

    try:
        weak = int(event.data.get("TicketEncryptionType", ""), 16) in _WEAK_TICKETS
        granted = int(event.data.get("Status", ""), 16) == 0
    except ValueError:
        return None

    account = service and service != "krbtgt" and not service.endswith("$")
    return "T1558.003" if weak and granted and account else None


def _process_hint(event: WindowsEvent) -> str | None:
    program = _file_name(_value(event, "NewProcessName"))
    command = event.data.get("CommandLine", "")

    if program == "reg.exe" and re.search(r"\sadd\s", command, re.IGNORECASE) and _RUN_KEY.search(command):
        return "T1547.001"

    if _file_name(_value(event, "ParentProcessName")) == "wmiprvse.exe":
        return "T1047"

    return _PROGRAMS.get(program)


def _hint(event: WindowsEvent) -> str | None:
    match event.event_id:
        case 4624:
            return "T1021.001" if event.data.get("LogonType") == "10" else None
        case 4625:
            return "T1110"
        case 4769:
            return _ticket_hint(event)
        case 4688:
            return _process_hint(event)
        case 4657:
            if event.data.get("OperationType") == _VALUE_DELETED:
                return None
            return _registry_hint(
                f"{event.data.get('ObjectName', '')}\\{event.data.get('ObjectValueName', '')}"
            )
        case 13:
            return _registry_hint(event.data.get("TargetObject", ""))
        case 19 | 20 | 21:
            return None if event.data.get("Operation") == "Deleted" else "T1546.003"
        case 5861:
            return "T1546.003"


def _user(event: WindowsEvent) -> str | None:
    """The bare account name, so one person looks the same in every event type."""
    if event.provider == SYSMON:
        user = _value(event, "User")
        return user.rsplit("\\", 1)[-1] if user else None

    if event.event_id == 4769:
        user = _value(event, "TargetUserName")
        return user.rsplit("@", 1)[0] if user else None

    if event.event_id == 4657:
        return _value(event, "SubjectUserName")

    user = _value(event, "TargetUserName")
    return user or (_value(event, "SubjectUserName") if event.event_id == 4688 else None)


def _process(event: WindowsEvent) -> str | None:
    name = {4688: "NewProcessName", 13: "Image"}.get(event.event_id, "ProcessName")
    return _value(event, name)


def normalize(
    event: WindowsEvent,
    host_ips: Mapping[str, str] | None = None,
    host_ids: Mapping[str, str] | None = None,
) -> dict[str, str | None] | None:
    """Return the common event, or None if this event type is not collected.

    host_ips maps host names to addresses.
    host_ids maps host names to asset UUIDs from the asset registry.
    """
    if event.event_id not in SUPPORTED.get(event.provider, ()):
        return None

    host = event.computer.split(".", 1)[0].lower()
    src_ip = _ip(_value(event, "IpAddress"))

    return {
        "timestamp_utc": _utc(event.time_created),
        "src_ip": src_ip,
        "dst_ip": (host_ips or {}).get(host) if src_ip else None,
        "host_id": (host_ids or {}).get(host),
        "user": _user(event),
        "process": _process(event),
        "mitre_hint": _hint(event),
        "raw_log": event.raw,
    }
