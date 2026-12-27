"""Log collection: Linux auth.log, syslog and auditd and the systemd journal (SRS M05-03), Suricata and firewall (M05-01)."""
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import timezone
from pathlib import Path

from pydantic import ValidationError

from blue.collectors import auditd, journal, network, syslog
from blue.inputs import asset_id_for
from blue.sanitize import Tags, sanitize
from blue.schema import Event, LogSource, Provenance

MAX_LINE = 16_384
MAX_EVE_LINE = 262_144   # an alert may carry copies of the traffic
SYNTHETIC_MARKER = "SYNTHETIC"


@dataclass(frozen=True)
class LineError:
    line_number: int
    reason: str


@dataclass
class Result:
    events: list[Event] = field(default_factory=list)
    tags: list[Tags] = field(default_factory=list)      # same order as events
    errors: list[LineError] = field(default_factory=list)


def collect(lines: Iterable[str], source: LogSource, provenance: Provenance,
            year: int | None = None, utc_offset: timezone | None = None,
            asset: str | None = None) -> Result:
    """Parse log lines. A bad line is reported and skipped; it never stops the run.

    year and utc_offset are needed for timestamps that do not carry them.
    asset names the registry host these logs came from (for example a lab VM).
    """
    asset_id = asset_id_for(asset)
    if asset and asset_id is None:
        raise ValueError(f"unknown asset hostname: {asset}")

    result, numbered = Result(), []
    limit = MAX_EVE_LINE if source is LogSource.SURICATA else MAX_LINE
    for number, line in enumerate(lines, 1):
        line = line.rstrip("\r\n").lstrip("\ufeff")
        if line.startswith("#"):
            if SYNTHETIC_MARKER in line and provenance is Provenance.LAB:
                raise ValueError("this file is marked SYNTHETIC; it cannot be labelled lab")
        elif not line.strip():
            continue
        elif len(line) > limit:
            result.errors.append(LineError(number, f"line longer than {limit} characters"))
        elif source is LogSource.SURICATA:
            try:
                numbered.append((number, network.read_eve(line)))
            except ValueError as exc:
                result.errors.append(LineError(number, str(exc)))
        elif source is LogSource.JOURNAL:
            try:
                text, marked = journal.read_entry(line)
            except ValueError as exc:
                result.errors.append(LineError(number, str(exc)))
                continue
            if marked and provenance is Provenance.LAB:
                raise ValueError(f"line {number} is marked SYNTHETIC; it cannot be labelled lab")
            numbered.append((number, text))
        else:
            numbered.append((number, line))

    # First pass: learn every run ID, so it is also removed where it appears alone.
    run_ids = {r for _, line in numbered for r in sanitize(line)[1].run_ids}
    cleaned = [(number, *sanitize(line, run_ids)) for number, line in numbered]

    if source is LogSource.AUDITD:
        records = auditd.parse(cleaned)
    elif source is LogSource.SURICATA:
        records = network.parse_suricata(cleaned)
    elif source in (LogSource.FIREWALL, LogSource.JOURNAL):   # the journal also holds the firewall lines
        records = network.parse_firewall(cleaned, year, utc_offset)
    else:
        records = syslog.parse(cleaned, year, utc_offset)

    for number, fields, tags, error in records:
        if error:
            result.errors.append(LineError(number, error))
            continue
        # Second clean: decoding (auditd hex) can reveal text that was hidden.
        raw_log = fields.pop("raw_log")
        host_id = fields.pop("host_id", None) or asset_id   # network logs find it by address
        fields, more = sanitize(fields, run_ids)
        try:
            event = Event(source=source, provenance=provenance, raw_log=raw_log,
                          host_id=host_id or asset_id_for(fields.get("hostname")), **fields)
        except ValidationError as exc:
            first = exc.errors()[0]
            result.errors.append(LineError(number, f"{first['loc'][0]}: {first['msg']}"))
            continue
        result.events.append(event)
        result.tags.append(Tags(tuple(dict.fromkeys(tags.run_ids + more.run_ids)),
                                tuple(dict.fromkeys(tags.stages + more.stages))))
    result.errors.sort(key=lambda e: e.line_number)
    return result


def collect_file(path: Path, source: LogSource, provenance: Provenance, **options) -> Result:
    """Read a log file. Bytes that are not UTF-8 are replaced, not fatal."""
    with path.open(encoding="utf-8", errors="replace") as handle:
        return collect(handle, source, provenance, **options)
