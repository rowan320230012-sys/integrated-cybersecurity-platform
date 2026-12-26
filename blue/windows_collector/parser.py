"""Read Windows Event Log XML, the format of wevtutil and of "Save as XML" in Event Viewer."""
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass

_EVENT_START = re.compile(r"(?=<Event[\s>])")  # not <Events>, <EventID> or <EventData>
_EVENT_END = "</Event>"


@dataclass(frozen=True)
class WindowsEvent:
    provider: str
    event_id: int
    time_created: str
    computer: str
    data: dict[str, str]  # the named fields of EventData or UserData
    raw: str


def decode(content: bytes) -> str:
    """Windows tools write UTF-8 or UTF-16, with or without a byte order mark."""
    if content.startswith((b"\xff\xfe", b"\xfe\xff")):
        return content.decode("utf-16", errors="replace")
    if b"\x00" in content[:4]:
        return content.decode("utf-16-le", errors="replace")
    return content.decode("utf-8-sig", errors="replace")


def split_events(text: str) -> list[str]:
    """Cut an export into single events, so one damaged event cannot spoil the others."""
    events = []
    for part in _EVENT_START.split(text)[1:]:  # [0] is whatever comes before the first event
        body, end, _ = part.partition(_EVENT_END)
        events.append(body + end)  # a cut-off event has no end tag; parse_event reports it
    return events


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]  # drop the XML namespace


def parse_event(raw: str) -> WindowsEvent:
    """Raises ValueError when the text is not a complete Windows event."""
    if "<!DOCTYPE" in raw or "<!ENTITY" in raw:  # never in a real event; can be an XML bomb
        raise ValueError("event contains a DTD")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as error:
        raise ValueError(f"broken XML: {error}") from None

    system = root.find("{*}System")
    if system is None:
        raise ValueError("event has no System section")
    provider, time = system.find("{*}Provider"), system.find("{*}TimeCreated")
    event_id = (system.findtext("{*}EventID") or "").strip()
    computer = (system.findtext("{*}Computer") or "").strip()
    if provider is None or time is None or not event_id.isdecimal() or not computer:
        raise ValueError("Provider, EventID, TimeCreated or Computer is missing")

    data = {}
    for item in root.iterfind("{*}EventData/{*}Data"):
        if name := item.get("Name"):
            data[name] = (item.text or "").strip()
    for item in root.iterfind("{*}UserData/*/*"):  # used by WMI-Activity
        data[_local(item.tag)] = (item.text or "").strip()
    return WindowsEvent(provider.get("Name", ""), int(event_id), time.get("SystemTime", ""),
                        computer, data, raw)
