"""
Red engine command line.

  python -m redteam.console.cli allowlist      show the hard-coded allowlist (M04-01)
  python -m redteam.console.cli targets        rank targets by GRC criticality (M02-01)
  python -m redteam.console.cli run            run a full exercise vs the bundled lab
  python -m redteam.console.cli run --waf      run vs the WAF-protected lab
  python -m redteam.console.cli evasion        demo E01-01 (recognise 403/429 and adapt)
  python -m redteam.console.cli scan           attack an UNSEEN app by crawl+probe (M02-05)
  python -m redteam.console.cli scan --url ..  crawl+probe any allowlisted loopback target
  python -m redteam.console.cli integrate      pull assets + push findings to the M01 hub (bonus)
  python -m redteam.console.cli workspace      serve the Workspace page (127.0.0.1:8900)
  python -m redteam.console.cli gui            interactive GUI: run + explore (127.0.0.1:8911)

Everything targets loopback / the lab subnet only (allowlist-enforced).
"""

from __future__ import annotations

import argparse
import json
import sys
from urllib.parse import urlencode

from ..agent.governor import RateGovernor
from ..agent.planner import RedEngine
from ..agent.session import SessionMemory
from ..config import default_config
from ..evasion.waf_evasion import adapt_and_send
from ..report.sink import FileSink
from ..safety.allowlist import describe_allowlist
from ..transport.http_client import Transport

# lab is a top-level package next to redteam/ (red/lab). Importable when running from red/.
from lab.server import LabServer


def _banner():
    al = describe_allowlist()
    print("=" * 70)
    print(" CNC 418 Red Team Engine — SANDBOXED")
    print(" Allowlist (hard-coded, M04-01):", ", ".join(al["allowed_networks"]))
    print("=" * 70)


def cmd_allowlist(args):
    print(json.dumps(describe_allowlist(), indent=2))


def cmd_targets(args):
    engine = RedEngine()
    ranked = engine.choose_targets(reachable_only=not args.all)
    print(f"{'RANK':<5}{'SCORE':<7}{'TIER':<6}{'HOST':<18}TYPE / rationale")
    for i, r in enumerate(ranked, 1):
        print(f"{i:<5}{r.score:<7}{r.asset.criticality_tier:<6}{r.asset.hostname:<18}"
              f"{r.asset.type}")
        print(f"       -> {r.rationale}")


def cmd_run(args):
    _banner()
    engine = RedEngine()
    target = engine.choose_targets(reachable_only=True)[0].asset
    print(f"[*] Top GRC-prioritised target: {target.hostname} "
          f"(tier {target.criticality_tier}, {target.type})")
    with LabServer(waf=args.waf) as lab:
        print(f"[*] Lab copy of target running at {lab.base_url} (waf={args.waf})")
        result = engine.run_against(target, override_base_url=lab.base_url)

    print(f"\n[*] Attack plan (brain, deterministic): {', '.join(result.plan)}")
    print(f"[*] Requests made: {result.governor_stats.get('requests_made')}  "
          f"(duplicates blocked: {result.governor_stats.get('duplicates_blocked')})")
    print(f"[+] VERIFIED findings: {len(result.findings)}   "
          f"[x] rejected (unproven): {len(result.rejected)}")
    for f in result.findings:
        tag = "CHAIN" if len(f.chain_steps) >= 2 else "     "
        print(f"    [{tag}] {f.severity.value.upper():<8} {f.cwe:<9} {f.title}")
    if result.rejected:
        print("\n[x] Anti-hallucination gate dropped these unproven guesses:")
        for r in result.rejected:
            print(f"      - {r['vector']}: {r['title']}  ({r['reason']})")

    sink = FileSink(default_config().out_dir)
    paths = sink.emit(result.findings, result.run_id)
    print(f"\n[*] Exported JSON  -> {paths['json']}")
    print(f"[*] Exported SARIF -> {paths['sarif']}")
    print(f"[*] Exported GRC   -> {paths['grc']}  (handout Red->GRC field names)")
    print(f"[*] Session memory -> {default_config().out_dir / ('session_' + result.run_id + '.json')}")
    chains = result.chains
    print(f"\n[=] {len(result.findings)} verified findings, {len(chains)} multi-step chain(s). "
          f"Open the Workspace page to view them.")


def cmd_juiceshop(args):
    """Attack a REAL app — a local OWASP Juice Shop — via the Juice Shop adapter.
    Still allowlist-gated: a URL off localhost/the lab subnet is refused on purpose."""
    import uuid
    from urllib.parse import urlparse
    from ..attacks.juiceshop import JuiceShopModule
    from ..inputs.asset_loader import Asset
    from ..safety.allowlist import AllowlistViolation, assert_url_allowed

    _banner()
    url = args.url.rstrip("/")
    try:
        assert_url_allowed(url)
    except AllowlistViolation as exc:
        print(f"[x] Refused by the hard-coded allowlist: {exc}")
        print("    This engine only attacks localhost / the lab subnet. Run Juice Shop "
              "locally:\n      docker run -d -p 3000:3000 bkimminich/juice-shop\n"
              "    and target http://localhost:3000. Attacking a site you don't own is "
              "out of scope (and illegal without written authorization).")
        return 2

    host = urlparse(url).hostname or "juice-shop"
    asset = Asset(asset_id=str(uuid.uuid4()), hostname=host, type="web_app",
                  criticality_tier=2, ip_or_url=url,
                  applicable_standards=("OWASP-TOP-10",))
    print(f"[*] Target (real app): {url}")
    result = RedEngine().run_against(asset, override_base_url=url,
                                     modules=[JuiceShopModule()])
    print(f"[*] Requests made: {result.governor_stats.get('requests_made')}")
    print(f"[+] VERIFIED findings: {len(result.findings)}   "
          f"[x] rejected (unproven): {len(result.rejected)}")
    for f in result.findings:
        tag = "CHAIN" if len(f.chain_steps) >= 2 else "     "
        print(f"    [{tag}] {f.severity.value.upper():<8} {f.cwe:<9} {f.title}")
    if not result.findings:
        print("    (nothing verified — is Juice Shop actually running at that URL? "
              "try opening it in a browser first.)")
    sink = FileSink(default_config().out_dir)
    paths = sink.emit(result.findings, result.run_id)
    print(f"\n[*] Exported JSON  -> {paths['json']}")
    print(f"[*] Exported SARIF -> {paths['sarif']}")
    return 0


def _print_scan(result):
    print(f"[*] Requests made: {result.governor_stats.get('requests_made')}  "
          f"(duplicates blocked: {result.governor_stats.get('duplicates_blocked')})")
    for n in result.memory.notes:
        if "crawler discovered" in n:
            print("[*] " + n[n.index("]") + 2:])
    print(f"[+] VERIFIED findings: {len(result.findings)}   "
          f"[x] rejected (unproven): {len(result.rejected)}")
    for f in result.findings:
        print(f"    {f.severity.value.upper():<8} {f.cwe:<9} {f.title}")
    if not result.findings:
        print("    (nothing verified — no injectable, reflected parameter was discovered.)")


def cmd_scan(args):
    """M02-05 — attack an UNSEEN web app: discover routes/params by crawling, then probe &
    verify. No route is hard-coded, proving the engine is not a thin wrapper around one app.
    Allowlist-gated like everything else (loopback / lab subnet only)."""
    import uuid
    from urllib.parse import urlparse
    from ..attacks.generic_web import GenericWebModule
    from ..inputs.asset_loader import Asset
    from ..safety.allowlist import AllowlistViolation, assert_url_allowed

    _banner()
    engine = RedEngine()

    if args.url:
        url = args.url.rstrip("/")
        try:
            assert_url_allowed(url)
        except AllowlistViolation as exc:
            print(f"[x] Refused by the hard-coded allowlist: {exc}")
            print("    scan only touches localhost / the lab subnet. Point it at a target you "
                  "run locally.")
            return 2
        host = urlparse(url).hostname or "unseen-target"
        asset = Asset(asset_id=str(uuid.uuid4()), hostname=host, type="web_app",
                      criticality_tier=2, ip_or_url=url,
                      applicable_standards=("OWASP-TOP-10",))
        print(f"[*] Unseen target (crawl + probe, no hard-coded routes): {url}")
        result = engine.run_against(asset, override_base_url=url, modules=[GenericWebModule()])
        _print_scan(result)
    else:
        from lab.unseen_app.app import UnseenLabServer
        asset = Asset(asset_id=str(uuid.uuid4()), hostname="unseen-blogbox", type="web_app",
                      criticality_tier=2, ip_or_url=None,
                      applicable_standards=("OWASP-TOP-10",))
        with UnseenLabServer() as lab:
            print(f"[*] UNSEEN demo app 'BlogBox' at {lab.base_url}")
            print("[*] Its routes (/catalog, /article, /contact) are NOTHING like PayLite's — "
                  "the engine was not built for them.")
            result = engine.run_against(asset, override_base_url=lab.base_url,
                                        modules=[GenericWebModule()])
        _print_scan(result)

    sink = FileSink(default_config().out_dir)
    paths = sink.emit(result.findings, result.run_id)
    print(f"\n[*] Exported JSON  -> {paths['json']}")
    print(f"[*] Exported SARIF -> {paths['sarif']}")
    print(f"[*] Exported GRC   -> {paths['grc']}")
    return 0


def cmd_evasion(args):
    _banner()
    print("[*] E01-01 demo: attacking the WAF-protected lab and adapting to 403/429.\n")
    import secrets
    beacon = "bc" + secrets.token_hex(3)
    payload = f"<script>window.__redbeacon&&window.__redbeacon('{beacon}')</script>"
    with LabServer(waf=True) as lab:
        gov = RateGovernor(default_config().governor)
        mem = SessionMemory(run_id="evasion-demo")
        transport = Transport(run_id="evasion-demo", governor=gov, memory=mem)

        def send(shaped):
            url = f"{lab.base_url}/search?{urlencode({'q': shaped})}"
            return transport.get(url, stage="exploitation",
                                 dedupe_payload=shaped)

        def is_success(r):
            # success = not blocked AND our beacon reflected verbatim in executable markup
            if r.status != 200:
                return False
            low = r.text.lower()
            return beacon in r.text and ("<svg" in low or "<script" in low)

        result = adapt_and_send(send, payload, is_success=is_success)

    print(" attempt | encoding          | status | blocked")
    print(" --------+-------------------+--------+--------")
    for a in result.attempts:
        print(f"   {result.attempts.index(a)+1:<5} | {a.encoding:<17} | {a.status:<6} | {a.blocked}")
    print()
    if result.success:
        print(f"[+] {result.note}")
        print("[*] The engine RECOGNISED the WAF block (403) and switched encoding/route "
              "instead of repeating the failing payload.")
    else:
        print(f"[x] {result.note}")


def cmd_integrate(args):
    """BONUS — wire Red into the shared platform: pull assets from M01, open an exercise,
    run against a lab copy, and PUSH verified findings to POST /api/v1/findings so the hub
    stores them, notifies GRC, and lets Blue read them. Allowlist-gated like everything else
    (the hub is on loopback)."""
    import os
    from ..integration.m01_client import M01Client
    from ..recon.prioritize import prioritize
    from ..report.api_sink import ApiSink
    from ..safety.allowlist import AllowlistViolation

    _banner()
    api = args.api.rstrip("/")
    key = args.key or os.getenv("RED_API_KEY")
    if not key:
        print("[x] No API key. Pass --key or set RED_API_KEY (see scripts/make_env.py).")
        return 2
    try:
        client = M01Client(api, key)
    except AllowlistViolation as exc:
        print(f"[x] Refused by the hard-coded allowlist — the hub must be on loopback / the "
              f"lab subnet: {exc}")
        return 2
    print(f"[*] Shared hub: {api}   (authenticating as role red_operator via X-API-Key)")

    # 1) PULL assets (API-01)
    try:
        assets = client.fetch_assets()
    except Exception as exc:   # noqa: BLE001
        print(f"[x] Could not reach the M01 API ({exc}).")
        print("    Start it first:  uvicorn main:app --host 127.0.0.1 --port 8000")
        return 2
    ranked = prioritize(assets, reachable_only=True)
    if not ranked:
        print("[x] No reachable web/API asset in the registry.")
        return 2
    target = ranked[0].asset
    print(f"[*] Pulled {len(assets)} assets from M01; top GRC-ranked reachable target: "
          f"{target.hostname} (tier {target.criticality_tier}, {target.type})")

    # 2) OPEN an exercise run (API-02)
    run_id = client.create_exercise(f"Red exercise vs {target.hostname}", [target.asset_id])
    print(f"[*] Opened exercise run: {run_id}")

    # 3) RUN against a lab copy on loopback (allowlist still applies)
    engine = RedEngine()
    with LabServer(waf=args.waf) as lab:
        print(f"[*] Lab copy of target at {lab.base_url} (waf={args.waf})")
        result = engine.run_against(target, run_id=run_id, override_base_url=lab.base_url)
    print(f"[+] Verified findings: {len(result.findings)}  "
          f"(rejected unproven: {len(result.rejected)})")

    # 4) PUSH verified findings to the hub (API-03)
    push = ApiSink(client).emit(result.findings, exercise_run_id=run_id)
    print(f"[*] POST /api/v1/findings -> created {push.created}, duplicates {push.duplicates}")
    for title, reason in push.rejected:
        print(f"    [x] hub rejected: {title}  ({reason})")
    client.close_exercise(run_id)

    # 5) CONFIRM the loop closed (API-03 read-back)
    stored = client.list_findings(run_id)
    print(f"\n[=] M01 now stores {len(stored)} finding(s) for this run. Blue can GET them and "
          f"GRC was queued via the outbox — the Red→Blue→GRC loop is closed.")
    for s in stored[:6]:
        tag = "CHAIN" if len(s.get("chain_steps", [])) >= 2 else "     "
        print(f"      [{tag}] {s['severity'].upper():<8} {s['cwe']:<9} {s['title']}")
    return 0


def cmd_workspace(args):
    from .workspace import create_workspace_app
    app = create_workspace_app()
    print("[*] Red Workspace on http://127.0.0.1:8900  (Ctrl+C to stop)")
    app.run(host="127.0.0.1", port=8900)


def cmd_gui(args):
    from .gui import create_gui_app
    _banner()
    app = create_gui_app()
    print("[*] Interactive Red Team Console on http://127.0.0.1:8911  (Ctrl+C to stop)")
    print("    Pick a target in the browser and press Run — the engine executes live.")
    app.run(host="127.0.0.1", port=args.port, threaded=True)


def main(argv=None):
    p = argparse.ArgumentParser(prog="redteam", description="CNC 418 Red Team engine")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("allowlist").set_defaults(func=cmd_allowlist)
    pt = sub.add_parser("targets"); pt.add_argument("--all", action="store_true")
    pt.set_defaults(func=cmd_targets)
    pr = sub.add_parser("run"); pr.add_argument("--waf", action="store_true")
    pr.set_defaults(func=cmd_run)
    sub.add_parser("evasion").set_defaults(func=cmd_evasion)
    ps = sub.add_parser("scan", help="attack an UNSEEN app by crawl+probe (M02-05)")
    ps.add_argument("--url", default=None,
                    help="allowlisted loopback target; omit to use the bundled unseen demo app")
    ps.set_defaults(func=cmd_scan)
    pj = sub.add_parser("juiceshop", help="attack a local OWASP Juice Shop (real app)")
    pj.add_argument("--url", default="http://localhost:3000")
    pj.set_defaults(func=cmd_juiceshop)
    pin = sub.add_parser("integrate", help="pull assets + push findings to the shared M01 API (bonus)")
    pin.add_argument("--api", default="http://127.0.0.1:8000")
    pin.add_argument("--key", default=None, help="RED_API_KEY (else taken from the environment)")
    pin.add_argument("--waf", action="store_true")
    pin.set_defaults(func=cmd_integrate)
    sub.add_parser("workspace").set_defaults(func=cmd_workspace)
    pg = sub.add_parser("gui", help="interactive GUI: run exercises and explore findings")
    pg.add_argument("--port", type=int, default=8911)
    pg.set_defaults(func=cmd_gui)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
