"""Command line: parse a Linux or network log file and print normalized events as JSON lines.

Run from the repository root:  python -m blue.cli --help
"""
import argparse
import json
import re
import sys
from collections.abc import Sequence
from datetime import timedelta, timezone
from pathlib import Path

from blue.collectors import collect_file
from blue.schema import LogSource, Provenance


def utc_offset(text: str) -> timezone:
    match = re.fullmatch(r"([+-])(\d\d):?(\d\d)", text)
    if not match or int(match[2]) > 14 or int(match[3]) > 59:
        raise argparse.ArgumentTypeError("use a form like +02:00 or +00:00")
    delta = timedelta(hours=int(match[2]), minutes=int(match[3]))
    return timezone(delta if match[1] == "+" else -delta)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m blue.cli", description="Blue Team tools.")
    commands = parser.add_subparsers(dest="command", required=True)
    parse = commands.add_parser(
        "parse", help="normalize a Linux or network log file",
        description="Print one JSON event per line. Bad lines are reported on stderr.",
        epilog="Example: python -m blue.cli parse blue/samples/auth.log --source auth "
               "--provenance synthetic")
    parse.add_argument("file", type=Path, help="log file to read")
    parse.add_argument("--source", required=True, choices=[s.value for s in LogSource if s is not LogSource.WINDOWS])
    parse.add_argument("--provenance", required=True, choices=[p.value for p in Provenance],
                       help="lab = recorded on your lab VM; synthetic = made up")
    parse.add_argument("--year", type=int, help="for timestamps like 'Dec 25 10:00:00'")
    parse.add_argument("--utc-offset", type=utc_offset, metavar="+02:00",
                       help="time zone of the log, if its timestamps have none "
                            "(write it as --utc-offset=-05:00 when negative)")
    parse.add_argument("--asset", metavar="HOSTNAME",
                       help="company asset these logs belong to, for example app-linux-01")
    parse.add_argument("--show-tags", action="store_true",
                       help="also print exercise tags (for scoring only)")
    parse.add_argument("--pretty", action="store_true", help="indented JSON")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Exit code 0: events printed. 1: nothing could be parsed. 2: wrong usage."""
    args = build_parser().parse_args(argv)
    try:
        result = collect_file(args.file, LogSource(args.source), Provenance(args.provenance),
                              year=args.year, utc_offset=args.utc_offset, asset=args.asset)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for event, tags in zip(result.events, result.tags):
        row = event.model_dump(mode="json")
        if args.show_tags:
            row = {"event": row, "tags": {"run_ids": tags.run_ids, "stages": tags.stages}}
        print(json.dumps(row, indent=2 if args.pretty else None))   # ASCII: safe on Windows
    for error in result.errors:
        print(f"line {error.line_number}: {error.reason}", file=sys.stderr)
    print(f"{len(result.events)} events, {len(result.errors)} bad lines", file=sys.stderr)
    return 1 if result.errors and not result.events else 0


if __name__ == "__main__":
    sys.exit(main())
