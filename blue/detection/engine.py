"""Run the rules over normalized events. Same events and settings, same alerts."""
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from ipaddress import ip_address

from blue.detection.config import Config
from blue.detection.rules import RULES, Rule, Seen, Signal
from blue.schema import Event
from blue.windows_collector.normalizer import FIELDS
from blue.windows_collector.parser import parse_event


@dataclass(frozen=True)
class Alert:
    rule: str
    mitre_technique: str
    reason: str                  # why this is suspicious, in words
    evidence: list[str]          # the facts, oldest first
    first_event_at: str
    last_event_at: str
    window_sec: int              # the settings that were used
    threshold: int
    count: int                   # different users, services or changes; at least the threshold
    host_ids: list[str]
    provenance: list[str]        # "unknown" for Windows events, which do not record it
    matched_events: list[dict]


@dataclass
class Report:
    alerts: list[Alert] = field(default_factory=list)
    checked: dict[str, int] = field(default_factory=dict)      # rule -> events it could use
    not_checked: dict[str, str] = field(default_factory=dict)  # rule -> the evidence that is missing


def prepare(event: Event | Mapping) -> Seen:
    """Accept both formats: Event (Linux, network) and the Windows dictionary, also read back from JSON."""
    row = event.model_dump(mode="json") if isinstance(event, Event) else dict(event)
    if missing := [name for name in FIELDS if name not in row]:
        raise ValueError(f"not a normalized event, missing: {', '.join(missing)}")
    if "event_type" in row:
        row = Event.model_validate(row).model_dump(mode="json")
    if not all(isinstance(row[name], str) for name in ("timestamp_utc", "raw_log")):
        raise ValueError("timestamp_utc and raw_log must be text")
    time = datetime.fromisoformat(row["timestamp_utc"])
    if time.tzinfo is None:
        raise ValueError("timestamp_utc has no time zone")
    if "event_type" in row:
        return Seen(time, row)
    if row["src_ip"] is not None:
        ip_address(row["src_ip"])   # raises ValueError
    if not all(isinstance(row[name], str | None) for name in ("user", "host_id")):
        raise ValueError("user and host_id must be text or null")
    windows = parse_event(row["raw_log"])
    return Seen(time, row, windows.event_id, windows.data)


def _bursts(signals: list[Signal], window: timedelta, threshold: int) -> Iterator[list[Signal]]:
    """Slide the window over time-ordered signals. Overlapping matches are one burst, so one alert."""
    counts: Counter[str] = Counter()
    start, burst = 0, None
    for end, signal in enumerate(signals):
        counts[signal.value] += 1
        while signal.time - signals[start].time > window:
            counts[signals[start].value] -= 1
            if not counts[signals[start].value]:
                del counts[signals[start].value]
            start += 1
        if len(counts) < threshold:
            continue
        if burst and start <= burst[1]:
            burst = (burst[0], end)
        else:
            if burst:
                yield signals[burst[0]:burst[1] + 1]
            burst = (start, end)
    if burst:
        yield signals[burst[0]:burst[1] + 1]


def _alert(rule: Rule, burst: list[Signal], window: int, threshold: int) -> Alert:
    values = list(dict.fromkeys(signal.value for signal in burst))
    seen = list({id(item): item for signal in burst for item in signal.events}.values())
    events = [item.event for item in seen]
    return Alert(
        rule=rule.name, mitre_technique=rule.technique, reason=rule.reason(burst[0].key, values),
        evidence=[f"{signal.events[-1].event['timestamp_utc']} {signal.fact}" for signal in burst],
        first_event_at=burst[0].events[-1].event["timestamp_utc"],
        last_event_at=burst[-1].events[-1].event["timestamp_utc"],
        window_sec=window, threshold=threshold, count=len(values),
        host_ids=sorted({e["host_id"] for e in events if e["host_id"]}),
        provenance=sorted({e.get("provenance") or "unknown" for e in events}), matched_events=events)


def detect(events: Iterable[Event | Mapping], config: Config = Config()) -> Report:
    """Events may come from several collectors and in any order. Raises ValueError for a wrong event."""
    seen = sorted((prepare(event) for event in events), key=lambda item: item.time)
    report = Report()
    for rule in RULES:
        signals, report.checked[rule.name] = rule.find(seen, config)
        if not report.checked[rule.name]:
            report.not_checked[rule.name] = f"no {rule.needs} in these events"
        window, threshold = rule.limits(config)
        by_key: dict[tuple, list[Signal]] = defaultdict(list)
        for signal in signals:
            by_key[signal.key].append(signal)
        for group in by_key.values():
            report.alerts += [_alert(rule, burst, window, threshold)
                              for burst in _bursts(group, timedelta(seconds=window), threshold)]
    report.alerts.sort(key=lambda alert: (datetime.fromisoformat(alert.first_event_at), alert.rule))
    return report
