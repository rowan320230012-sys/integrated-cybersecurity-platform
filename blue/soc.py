"""The whole Blue pipeline: logs, detection, explanation, brief, response request and incident.

python -m blue.soc run --auth auth.log --windows events.xml --provenance synthetic --out blue_output
python -m blue.soc patch --finding fixtures/finding_sample.json --by NAME      (virtual patch retest in the lab)
python -m blue.soc list | approve ID --by NAME | reject ID --by NAME --reason TEXT   (all with --out)
Everything is a dry run unless --live is given, which works only inside the lab container.
"""
import argparse
import os
import sys
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from uuid import UUID

import httpx

from blue.collectors import collect_file
from blue.response.gate import PENDING, Request, Responder, recommend
from blue.response.incidents import apply_decision, build, send
from blue.response.virtual_patch import validate
from blue.schema import Event, LogSource, Provenance
from blue.triage import analyze
from blue.triage.brief import write_brief
from blue.windows_adapter import to_events
from blue.windows_collector import collect_file as collect_windows
from blue.windows_collector.inputs import host_assets
from shared.models.finding import Finding
from shared.models.incident import Incident


def read(files: dict[LogSource, list[Path]], provenance: Provenance) -> tuple[list[Event], set[str], int]:
    """(events, exercise run IDs, bad lines). The IDs stay apart from the events (DEP-02)."""
    events, runs, bad = [], set(), 0
    for source, paths in files.items():
        for path in paths:
            if source is LogSource.WINDOWS:
                hosts = host_assets()
                result = collect_windows(path, {n: a["ip"] for n, a in hosts.items()},
                                         {n: a["asset_id"] for n, a in hosts.items()})
                events += to_events(result.events, provenance)
            else:
                result = collect_file(path, source, provenance)
                events += result.events
            runs |= {run for tags in result.tags for run in tags.run_ids}
            bad += len(result.errors)
    return events, runs, bad


def _write(folder: Path, name: str, text: str) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text(text, encoding="utf-8")


def _deliver(incident: Incident, url: str | None) -> bool:
    if not url:
        return True
    try:
        print(f"  shared API: {send(incident, url, os.getenv('BLUE_API_KEY', ''))}")
        return True
    except httpx.HTTPError as problem:       # the file is kept; run again to send it later
        print(f"  shared API not reached ({type(problem).__name__}); the incident file is kept", file=sys.stderr)
        return False


def run(args) -> int:
    files = {source: getattr(args, source.value) or [] for source in LogSource}
    if not any(files.values()):
        raise ValueError("give at least one log file")
    provenance = Provenance(args.provenance)
    events, runs, bad = read(files, provenance)
    model = None
    if not args.no_ml:
        if args.model:
            from blue.anomaly.pipeline import load
            model = load(args.model).model
        else:
            from blue.anomaly.dataset import build_dataset, split_scenarios
            from blue.anomaly.model import train
            model = train(split_scenarios(build_dataset())[0])
    detections, notes = analyze(events, model)
    responder = Responder(args.out / "actions.jsonl", live=args.live)
    known = {r.incident_id for r in responder.requests.values()}
    run_id = UUID(next(iter(runs))) if len(runs) == 1 else None    # added after detection, for correlation only
    ok = True
    for d in detections:
        d = replace(d, provenance=(provenance.value,))
        incident = build(d, None, run_id)
        key = str(incident.incident_id)
        path = args.out / "incidents" / f"{key}.json"
        if key in known and path.exists():
            incident = Incident.model_validate_json(path.read_text(encoding="utf-8"))
            print(f"{d.alert_type} {key}: already handled")
        else:
            requests = [responder.request(action, d, key) for action in recommend(d)]
            incident = build(d, requests[0] if requests else None, run_id)
            _write(path.parent, path.name, incident.model_dump_json(indent=2))
            _write(args.out / "briefs", f"{key}.md", write_brief(d).text + "\n")
            print(f"{d.alert_type} {d.mitre_technique} {d.src_ip or ''} score {d.confidence:.2f} "
                  f"by {d.detector}: {key}")
            for r in requests:
                print(f"  {r.kind} {r.target}: {r.status} ({r.decision}) request {r.request_id}")
        ok &= _deliver(incident, args.post)
    for note in notes:
        print(note, file=sys.stderr)
    print(f"{len(events)} events, {bad} bad lines, {len(detections)} incidents", file=sys.stderr)
    return 0 if ok else 1


def patch(args) -> int:
    finding = Finding.model_validate_json(args.finding.read_text(encoding="utf-8"))
    outcome = validate(finding, args.by)
    print("\n".join(outcome.evidence))
    print("virtual patch verified" if outcome.verified else "virtual patch NOT verified")
    if outcome.incident is None:
        return 1
    incident = outcome.incident
    _write(args.out / "incidents", f"{incident.incident_id}.json", incident.model_dump_json(indent=2))
    print(f"mttd_sec {incident.mttd_sec} mttc_sec {incident.mttc_sec} mttr_sec {incident.mttr_sec}")
    return 0 if _deliver(incident, args.post) else 1


def _update(args, request: Request) -> int:
    """Put a person's decision into the incident file and, if asked, into the shared API."""
    print(f"{request.kind} {request.target}: {request.status} {request.result}")
    path = args.out / "incidents" / f"{request.incident_id}.json"
    if not path.exists():
        return 0
    incident = Incident.model_validate_json(path.read_text(encoding="utf-8"))
    if incident.containment.action.split(" (")[0] != f"{request.kind} {request.target}":
        return 0          # a second action; the incident describes the preferred one
    incident = apply_decision(incident, request)
    _write(path.parent, path.name, incident.model_dump_json(indent=2))
    return 0 if _deliver(incident, args.post) else 1


def main(argv: Sequence[str] | None = None) -> int:
    """Exit code 0: done. 1: the shared API was not reached or the patch failed. 2: wrong usage."""
    parser = argparse.ArgumentParser(prog="python -m blue.soc", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    subs = {name: commands.add_parser(name) for name in ("run", "patch", "list", "approve", "reject")}
    for name, sub in subs.items():
        sub.add_argument("--out", type=Path, default=Path("blue_output"))
        if name != "list":
            sub.add_argument("--post", metavar="URL", help="shared API, for example http://127.0.0.1:8000")
            sub.add_argument("--live", action="store_true", help="really run iptables; only inside the lab container")
        if name in ("approve", "reject"):
            sub.add_argument("request_id")
        if name in ("patch", "approve", "reject"):
            sub.add_argument("--by", required=True, help="name of the person who decides")
    for source in LogSource:
        subs["run"].add_argument(f"--{source.value}", type=Path, action="append", metavar="FILE")
    subs["run"].add_argument("--provenance", required=True, choices=[p.value for p in Provenance])
    subs["run"].add_argument("--no-ml", action="store_true", help="rules only")
    subs["run"].add_argument("--model", type=Path, metavar="FOLDER", help="a model saved by python -m blue.anomaly")
    subs["patch"].add_argument("--finding", type=Path, required=True, help="a verified finding in the API-03 format")
    subs["reject"].add_argument("--reason", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "run":
            return run(args)
        if args.command == "patch":
            return patch(args)
        responder = Responder(args.out / "actions.jsonl", live=getattr(args, "live", False))
        if responder.damaged:
            print(f"warning: unreadable lines in {responder.log}: {responder.damaged}", file=sys.stderr)
        if args.command == "list":
            for r in responder.requests.values():
                print(f"{r.request_id} {r.status:16} {r.kind} {r.target} tier {r.tier} "
                      f"score {r.confidence:.2f}: {r.decision}")
                if r.status == PENDING:      # the person must see why before deciding
                    print("  why:", r.reason, "\n  features:", "; ".join(r.features))
                    print("\n".join(f"  evidence: {line}" for line in r.evidence))
                    print("  would run:", r.commands)
            return 0
        if args.command == "approve":
            return _update(args, responder.approve(args.request_id, args.by))
        return _update(args, responder.reject(args.request_id, args.by, args.reason))
    except (OSError, ValueError) as problem:
        print(f"error: {problem}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
