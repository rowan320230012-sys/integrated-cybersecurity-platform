"""
Red engine command line.

  python -m redteam.console.cli allowlist      show the hard-coded allowlist (M04-01)
  python -m redteam.console.cli targets        rank targets by GRC criticality (M02-01)
  python -m redteam.console.cli run            run a full exercise vs the bundled lab
  python -m redteam.console.cli run --waf      run vs the WAF-protected lab
  python -m redteam.console.cli evasion        demo E01-01 (recognise 403/429 and adapt)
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
    pj = sub.add_parser("juiceshop", help="attack a local OWASP Juice Shop (real app)")
    pj.add_argument("--url", default="http://localhost:3000")
    pj.set_defaults(func=cmd_juiceshop)
    sub.add_parser("workspace").set_defaults(func=cmd_workspace)
    pg = sub.add_parser("gui", help="interactive GUI: run exercises and explore findings")
    pg.add_argument("--port", type=int, default=8911)
    pg.set_defaults(func=cmd_gui)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
