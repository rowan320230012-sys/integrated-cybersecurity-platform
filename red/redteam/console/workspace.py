"""
The standalone Red Workspace page (Flask). Shows the verified findings and chains the
engine produced (reads red/out/findings_*.json). This satisfies the "Definition of done":
a weakness the engine found and proved appears here, including one chain of >=2 steps.

Run:  python -m redteam.console.cli workspace    (serves on http://127.0.0.1:8900)
"""

from __future__ import annotations

import glob
import json
from pathlib import Path

from flask import Flask

from ..config import OUT_DIR
from ..safety.allowlist import describe_allowlist

_PAGE = """<!doctype html><html><head><meta charset="utf-8">
<title>Red Workspace — CNC 418</title>
<style>
 body{{font-family:system-ui,Segoe UI,Arial;margin:2rem;background:#0f1115;color:#e6e6e6}}
 h1{{color:#ff6b6b}} .sev-critical{{color:#ff5252;font-weight:700}}
 .sev-high{{color:#ff9800;font-weight:700}} .sev-medium{{color:#ffd54f}}
 .sev-low,.sev-info{{color:#90caf9}}
 .card{{background:#1a1d24;border:1px solid #2a2f3a;border-radius:10px;padding:1rem;margin:1rem 0}}
 code,pre{{background:#0b0d11;color:#c3e88d;padding:.15rem .35rem;border-radius:4px;white-space:pre-wrap}}
 .chain{{border-left:3px solid #ff6b6b;padding-left:.8rem;margin:.4rem 0}}
 .tag{{display:inline-block;background:#263238;border-radius:4px;padding:.1rem .4rem;margin-right:.3rem;font-size:.8rem}}
 .muted{{color:#90a4ae}}
</style></head><body>
<h1>Red Team Workspace — verified findings</h1>
<p class="muted">Allowlist: {allowlist} &middot; every finding below was PROVEN by code
(anti-hallucination gate M04-03). AI-planned, code-verified.</p>
{body}
</body></html>"""


def _render_finding(f: dict) -> str:
    sev = f.get("severity", "info")
    chain = ""
    if f.get("chain_steps"):
        steps = "".join(
            f"<div class='chain'><b>Step {s.get('step')}:</b> {s.get('description','')}"
            f"<br><span class='muted'>req:</span> <code>{s.get('request','')}</code>"
            f"<br><span class='muted'>obs:</span> {s.get('observation','')}</div>"
            for s in f["chain_steps"]
        )
        chain = f"<p><b>Chain ({len(f['chain_steps'])} steps):</b></p>{steps}"
    return f"""<div class="card">
      <h3 class="sev-{sev}">{f.get('title','')}</h3>
      <div>
        <span class="tag">{f.get('cwe','')}</span>
        <span class="tag">STRIDE: {f.get('stride','')}</span>
        <span class="tag">{f.get('mitre_attack_id','')}</span>
        <span class="tag">CVSS {f.get('cvss_score','')}</span>
        <span class="tag sev-{sev}">{sev}</span>
      </div>
      <p>{f.get('description','')}</p>
      <p class="muted">verified by: {f.get('verification_method','')}</p>
      <details><summary>PoC</summary><pre>{f.get('poc','')}</pre></details>
      {chain}
    </div>"""


def load_all_findings(out_dir: Path) -> list[dict]:
    findings: list[dict] = []
    for path in sorted(glob.glob(str(out_dir / "findings_*.json"))):
        try:
            findings.extend(json.loads(Path(path).read_text(encoding="utf-8")))
        except Exception:
            continue
    return findings


def create_workspace_app(out_dir: Path | None = None) -> Flask:
    out_dir = out_dir or OUT_DIR
    app = Flask(__name__)

    @app.get("/")
    def index():
        findings = load_all_findings(out_dir)
        if not findings:
            body = ("<div class='card'>No findings yet. Run an exercise first: "
                    "<code>python -m redteam.console.cli run</code></div>")
        else:
            chains = [f for f in findings if len(f.get("chain_steps", [])) >= 2]
            summary = (f"<div class='card'><b>{len(findings)}</b> verified findings, "
                       f"<b>{len(chains)}</b> of them multi-step chains.</div>")
            body = summary + "".join(_render_finding(f) for f in findings)
        al = ", ".join(describe_allowlist()["allowed_networks"])
        return _PAGE.format(allowlist=al, body=body)

    return app
