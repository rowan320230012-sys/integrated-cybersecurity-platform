"""Command line: reads the JSON lines of the collectors, prints one JSON alert per line."""
import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path

from blue.detection.config import Config, load_config
from blue.detection.engine import detect, prepare
from blue.windows_collector.parser import decode


def main(argv: Sequence[str] | None = None) -> int:
    """Exit code 0: the events were checked. 1: no usable event. 2: wrong usage."""
    parser = argparse.ArgumentParser(prog="python -m blue.detection", description=__doc__)
    parser.add_argument("files", nargs="+", type=Path, help="saved output of blue.cli parse or blue.windows_collector")
    parser.add_argument("--config", type=Path, help='JSON settings, for example {"spray_min_users": 5}')
    args = parser.parse_args(argv)

    events, errors = [], 0
    try:
        config = load_config(args.config) if args.config else Config()
        for path in args.files:
            for number, line in enumerate(decode(path.read_bytes()).split("\n"), 1):   # PowerShell writes UTF-16
                if not line.strip():
                    continue
                try:
                    event = json.loads(line)
                    prepare(event)
                except (ValueError, TypeError) as error:
                    errors += 1
                    print(f"{path} line {number}: {str(error).splitlines()[0]}", file=sys.stderr)
                else:
                    events.append(event)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    report = detect(events, config)
    for alert in report.alerts:
        print(json.dumps(asdict(alert)))
    for rule, reason in report.not_checked.items():
        print(f"{rule}: NOT CHECKED, {reason}", file=sys.stderr)
    print(f"{len(events)} events, {errors} bad lines, {len(report.alerts)} alerts", file=sys.stderr)
    return 1 if errors and not events else 0


if __name__ == "__main__":
    sys.exit(main())
