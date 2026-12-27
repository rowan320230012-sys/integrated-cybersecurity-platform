"""Linux collector for Kali: sends what is new in the system logs to the Blue Team application.

python -m blue.linux_collector --check                  which logs this computer has
python -m blue.linux_collector --asset dev-wiki-01      collect once
python -m blue.linux_collector --asset dev-wiki-01 --every 30      again every 30 seconds, until Ctrl+C

It only reads. The journal holds sign-ins, sudo, cron, services and UFW/iptables lines. auditd and Suricata have their
own files and are read if they are installed. Test events (journal field SYNTHETIC) are always sent as synthetic.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path

import httpx
from dotenv import load_dotenv

from blue.collectors.journal import SYNTHETIC_FIELD
from blue.schema import LogSource, Provenance

ROOT = Path(__file__).resolve().parents[1]
PROGRAMS = ("sshd", "sshd-session", "sudo", "CRON", "crontab", "systemd", "kernel")   # nothing else is read
FIELDS = ("__REALTIME_TIMESTAMP", "_HOSTNAME", "SYSLOG_IDENTIFIER", "_COMM", "_PID", "MESSAGE", SYNTHETIC_FIELD)
FILES = {LogSource.AUDITD: Path("/var/log/audit/audit.log"), LogSource.SURICATA: Path("/var/log/suricata/eve.json")}
MAX_ENTRIES, MAX_BYTES = 20_000, 15_000_000      # for one round; the rest follows in the next one


def _journalctl(*options: str) -> list[str]:
    reply = subprocess.run(["journalctl", "--no-pager", "-q", "-o", "json", *options], capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
    if reply.returncode:
        raise OSError(reply.stderr.strip() or "journalctl failed")
    return reply.stdout.splitlines()


def check() -> list[tuple[str, str]]:
    """(log, state) of everything this collector can read."""
    if not shutil.which("journalctl"):
        rows = [("systemd journal", "not found")]
    else:
        seen = bool(_journalctl("-n", "1", "_UID=0"))
        rows = [("systemd journal", "ready" if seen else "no permission: use sudo or join the group adm")]
    for source, path in FILES.items():
        try:
            state = "ready" if os.access(path, os.R_OK) else "no permission: use sudo" if path.exists() else "not installed"
        except PermissionError:
            state = "no permission: use sudo"
        rows.append((f"{source.value} {path}", state))
    for path in ("/var/log/auth.log", "/var/log/syslog", "/var/log/ufw.log"):
        rows.append((path, "present, its lines are also in the journal" if Path(path).exists() else
                     "not present, the journal is used"))
    return rows


def read_journal(cursor: str | None, since: str) -> tuple[list[dict], str | None]:
    """(new entries with only the fields we need, where to go on)."""
    start = ["--after-cursor", cursor] if cursor else ["--since", since]
    rows = [json.loads(line) for line in _journalctl(*start, *(o for name in PROGRAMS for o in ("-t", name)))][:MAX_ENTRIES]
    kept = [{name: row[name] for name in FIELDS if name in row} for row in rows
            if row.get("SYSLOG_IDENTIFIER") != "kernel" or " OUT=" in str(row.get("MESSAGE"))]   # firewall lines only
    return kept, rows[-1]["__CURSOR"] if rows else cursor


def read_file(path: Path, place: list[int] | None) -> tuple[bytes, list[int]]:
    """(new complete lines, [file number, position]). A new or shorter file is read from its start."""
    with path.open("rb") as handle:
        info = os.fstat(handle.fileno())
        start = place[1] if place and place[0] == info.st_ino and place[1] <= info.st_size else 0
        handle.seek(start)
        data = handle.read(MAX_BYTES)
    data = data[:data.rfind(b"\n") + 1]
    return data, [info.st_ino, start + len(data)]


def collect_once(client: httpx.Client, state: dict, provenance: Provenance, asset: str | None, since: str) -> int:
    """Send what is new and return the number of events. The state moves on only after the application has the data."""
    total = 0

    def send(source: LogSource, data: bytes, origin: Provenance) -> None:
        nonlocal total
        name = f"{source.value} {datetime.now(timezone.utc):%Y-%m-%d %H:%M:%SZ}"
        reply = client.post(f"/api/collectors/{source.value}", content=data,
                            params={"name": name, "provenance": origin.value} | ({"asset": asset} if asset else {}))
        if reply.status_code == 409:          # sent before, but the answer was lost
            return
        if reply.is_error:
            raise ValueError(f"the application refused {source.value}: {reply.status_code} {reply.text[:300]}")
        result = reply.json()
        total += result["events"]
        print(f"{source.value} ({origin.value}): {result['events']} events, {result['bad']} bad lines", flush=True)

    if shutil.which("journalctl"):
        rows, cursor = read_journal(state.get("journal"), since)
        for origin, marked in ((provenance, False), (Provenance.SYNTHETIC, True)):
            if part := [json.dumps(row) for row in rows if (SYNTHETIC_FIELD in row) is marked]:
                send(LogSource.JOURNAL, "\n".join(part).encode(), origin)
        state["journal"] = cursor
    for source, path in FILES.items():
        if os.access(path, os.R_OK):
            data, place = read_file(path, state.get(source.value))
            if data.strip():
                send(source, data, provenance)
            state[source.value] = place
    return total


def main(argv: Sequence[str] | None = None) -> int:
    """Exit code 0: done. 1: the logs or the application could not be read or reached. 2: wrong usage."""
    parser = argparse.ArgumentParser(prog="python -m blue.linux_collector", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="only show which logs can be read")
    parser.add_argument("--url", default="http://127.0.0.1:8006", help="the Blue Team application")
    parser.add_argument("--asset", metavar="HOSTNAME", help="the company asset this computer plays, from fixtures/assets.json")
    parser.add_argument("--provenance", choices=[p.value for p in Provenance], default="lab")
    parser.add_argument("--since", default="-1h", help="how far back the first run reads the journal (default -1h)")
    parser.add_argument("--every", type=int, metavar="SECONDS", help="collect again and again")
    parser.add_argument("--state", type=Path, default=ROOT / "blue_output" / "linux_collector.json",
                        help="remembers what was sent, so that nothing is sent twice")
    args = parser.parse_args(argv)
    load_dotenv(ROOT / ".env")
    if args.check:
        for name, state in check():
            print(f"{name:36} {state}")
        return 0
    if not (key := os.getenv("BLUE_API_KEY")):
        print("BLUE_API_KEY is missing. Run this once: python scripts/make_env.py", file=sys.stderr)
        return 2
    try:
        with httpx.Client(base_url=args.url, timeout=120, headers={"X-API-Key": key, "X-Blue-UI": "1"}) as client:
            while True:
                state = json.loads(args.state.read_text(encoding="utf-8")) if args.state.exists() else {}
                count = collect_once(client, state, Provenance(args.provenance), args.asset, args.since)
                args.state.parent.mkdir(parents=True, exist_ok=True)
                args.state.write_text(json.dumps(state), encoding="utf-8")
                if not args.every:
                    print(f"{count} new events sent")
                    return 0
                time.sleep(args.every)
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError, httpx.HTTPError) as problem:
        print(f"error: {problem}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
