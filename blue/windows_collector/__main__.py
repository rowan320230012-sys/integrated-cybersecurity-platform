
"""Command line: prints one JSON event per line; messages go to stderr."""
import argparse
import json
import sys
from pathlib import Path

from blue.windows_collector.collector import collect_file, collect_live
from blue.windows_collector.inputs import host_assets

SAMPLE = Path(__file__).parent / "samples" / "synthetic_events.xml"


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="python -m blue.windows_collector",
        description=__doc__,
    )

    source = parser.add_mutually_exclusive_group()
    source.add_argument("--file", type=Path, help="an XML export")
    source.add_argument(
        "--live",
        action="store_true",
        help="read this Windows computer (as administrator)",
    )

    parser.add_argument("--max", type=int, default=200)
    args = parser.parse_args()

    try:
        assets = host_assets()

        host_ips = {
            hostname: details["ip"]
            for hostname, details in assets.items()
        }

        host_ids = {
            hostname: details["asset_id"]
            for hostname, details in assets.items()
        }

        if args.live:
            result = collect_live(args.max, host_ips, host_ids)
        else:
            if args.file is None:
                print(
                    "Using SYNTHETIC sample data, not real telemetry.",
                    file=sys.stderr,
                )

            result = collect_file(
                args.file or SAMPLE,
                host_ips,
                host_ids,
            )

    except (OSError, RuntimeError, ValueError, KeyError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    for event in result.events:
        print(json.dumps(event))

    for error in result.errors:
        print(f"warning: {error}", file=sys.stderr)

    print(
        f"{len(result.events)} events, {result.skipped} skipped, "
        f"{len(result.errors)} errors",
        file=sys.stderr,
    )

    return 1 if result.errors and not result.events else 0


if __name__ == "__main__":
    sys.exit(main())
