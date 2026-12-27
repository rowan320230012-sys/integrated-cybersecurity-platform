"""Turn the Windows collector's dictionaries into the common Event (SRS M05-04).

The collector itself is not changed. It has already removed exercise tags.
"""
from collections.abc import Iterable

from blue.schema import Event, EventType, LogSource, Provenance
from blue.windows_collector.parser import parse_event

_TYPES = {4624: EventType.AUTH_SUCCESS, 4625: EventType.AUTH_FAILURE,
          4688: EventType.PROCESS_EXECUTION}


def to_events(records: Iterable[dict], provenance: Provenance) -> list[Event]:
    """records is Result.events of blue.windows_collector. Other event IDs become OTHER."""
    events = []
    for record in records:
        raw = record["raw_log"]
        if provenance is Provenance.LAB and "SYNTHETIC" in raw:
            raise ValueError("this event is marked SYNTHETIC; it cannot be labelled lab")
        parsed = parse_event(raw)
        attributes = {"windows_event_id": str(parsed.event_id)}
        if logon_type := parsed.data.get("LogonType"):
            attributes["logon_type"] = logon_type
        events.append(Event(
            source=LogSource.WINDOWS, provenance=provenance,
            event_type=_TYPES.get(parsed.event_id, EventType.OTHER),
            hostname=parsed.computer.split(".", 1)[0].lower(),
            attributes=attributes, **record))
    return events
