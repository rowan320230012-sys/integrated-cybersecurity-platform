
"""Collect events from an exported XML file or from the event log of this Windows computer."""
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from blue.windows_collector.normalizer import SECURITY, SUPPORTED, SYSMON, WMI, normalize
from blue.windows_collector.parser import decode, parse_event, split_events

CHANNELS = {
    "Security": SECURITY,
    "Microsoft-Windows-Sysmon/Operational": SYSMON,
    "Microsoft-Windows-WMI-Activity/Operational": WMI,
}


@dataclass
class Result:
    events: list[dict] = field(default_factory=list)
    skipped: int = 0
    errors: list[str] = field(default_factory=list)


def collect_text(
    text: str,
    host_ips: Mapping[str, str] | None = None,
    host_ids: Mapping[str, str] | None = None,
) -> Result:
    result = Result()

    for number, raw in enumerate(split_events(text), start=1):
        try:
            event = normalize(parse_event(raw), host_ips, host_ids)
        except ValueError as error:
            result.errors.append(f"event {number}: {error}")
            continue

        if event is None:
            result.skipped += 1
        else:
            result.events.append(event)

    return result


def collect_file(
    path: str | Path,
    host_ips: Mapping[str, str] | None = None,
    host_ids: Mapping[str, str] | None = None,
) -> Result:
    return collect_text(decode(Path(path).read_bytes()), host_ips, host_ids)


def _command(channel: str, max_events: int) -> list[str]:
    ids = " or ".join(f"EventID={i}" for i in SUPPORTED[CHANNELS[channel]])

    return [
        "wevtutil",
        "qe",
        channel,
        f"/q:*[System[({ids})]]",
        f"/c:{max_events}",
        "/rd:true",
        "/f:xml",
        "/uni:true",
    ]


def collect_live(
    max_events: int = 200,
    host_ips: Mapping[str, str] | None = None,
    host_ids: Mapping[str, str] | None = None,
) -> Result:
    """Read the newest events of each log once. Read-only; Security needs administrator rights."""
    if sys.platform != "win32":
        raise RuntimeError("live collection works only on Windows; use an exported XML file")

    if max_events < 1:
        raise ValueError("max_events must be at least 1")

    result = Result()

    for channel in CHANNELS:
        try:
            reply = subprocess.run(
                _command(channel, max_events),
                capture_output=True,
                timeout=60,
                creationflags=getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0),
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            result.errors.append(f"{channel}: {error}")
            continue

        if reply.returncode != 0:
            result.errors.append(
                f"{channel}: not readable (wevtutil code {reply.returncode})"
            )
            continue

        part = collect_text(decode(reply.stdout), host_ips, host_ids)
        result.events += part.events
        result.skipped += part.skipped
        result.errors += [f"{channel}: {error}" for error in part.errors]

    return result
