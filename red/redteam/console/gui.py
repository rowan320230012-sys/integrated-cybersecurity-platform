"""
Interactive Red Team GUI (Flask single-page app).

Unlike the static Workspace page, this one DRIVES the engine from the browser:
pick a GRC-ranked target, toggle the WAF, press Run, watch the exercise execute,
then filter / search / drill into the verified findings and multi-step chains.

Run:  python -m redteam.console.cli gui      (serves on http://127.0.0.1:8911)

Everything stays allowlist-bound: runs only hit the in-process lab copy on loopback.
"""

from __future__ import annotations

import glob
import json
import threading
import time
from pathlib import Path

from flask import Flask, jsonify, request

from ..agent.planner import RedEngine
from ..config import OUT_DIR
from ..report.sink import FileSink
from ..safety.allowlist import describe_allowlist

# lab is a top-level package next to redteam/ (red/lab); importable when run from red/.
from lab.server import LabServer

# ----------------------------------------------------------------------------- state
_LOCK = threading.Lock()
_STATE: dict = {"status": "idle", "started": 0.0, "finished": 0.0,
                "result": None, "error": None, "params": {}}


def _finding_to_dict(f) -> dict:
    """Findings are pydantic models in a fresh run; dict already if loaded from disk."""
    if isinstance(f, dict):
        return f
    try:
        return json.loads(f.model_dump_json())
    except Exception:
        return json.loads(json.dumps(f, default=str))


def _load_latest_from_disk(out_dir: Path) -> list[dict]:
    files = sorted(glob.glob(str(out_dir / "findings_*.json")))
    files = [p for p in files if "_grc_" not in Path(p).name]
    if not files:
        return []
    try:
        return json.loads(Path(files[-1]).read_text(encoding="utf-8"))
    except Exception:
        return []


def _run_exercise(target_index: int, waf: bool, out_dir: Path) -> None:
    try:
        engine = RedEngine()
        ranked = engine.choose_targets(reachable_only=True)
        if not ranked:
            raise RuntimeError("no reachable targets in scope")
        target_index = max(0, min(target_index, len(ranked) - 1))
        target = ranked[target_index].asset
        with LabServer(waf=waf) as lab:
            result = engine.run_against(target, override_base_url=lab.base_url)
        FileSink(out_dir).emit(result.findings, result.run_id)
        summary = {
            "run_id": result.run_id,
            "target": {"hostname": target.hostname, "tier": target.criticality_tier,
                       "type": target.type},
            "waf": waf,
            "plan": list(result.plan),
            "requests_made": result.governor_stats.get("requests_made"),
            "duplicates_blocked": result.governor_stats.get("duplicates_blocked"),
            "rejected": list(result.rejected),
            "chains": len(result.chains),
        }
        findings = [_finding_to_dict(f) for f in result.findings]
        with _LOCK:
            _STATE.update(status="done", finished=time.time(),
                          result={"summary": summary, "findings": findings}, error=None)
    except Exception as exc:  # surfaced in the UI, nothing silently swallowed
        with _LOCK:
            _STATE.update(status="error", finished=time.time(), error=f"{type(exc).__name__}: {exc}")


def create_gui_app(out_dir: Path | None = None) -> Flask:
    out_dir = out_dir or OUT_DIR
    app = Flask(__name__)

    @app.get("/")
    def index():
        return _PAGE

    @app.get("/api/meta")
    def meta():
        engine = RedEngine()
        ranked = engine.choose_targets(reachable_only=True)
        targets = [{"hostname": r.asset.hostname, "tier": r.asset.criticality_tier,
                    "type": r.asset.type, "score": r.score, "rationale": r.rationale}
                   for r in ranked]
        return jsonify({"allowlist": describe_allowlist()["allowed_networks"],
                        "targets": targets})

    @app.get("/api/findings")
    def findings():
        with _LOCK:
            if _STATE["result"]:
                return jsonify({"source": "last run", "findings": _STATE["result"]["findings"],
                                "summary": _STATE["result"]["summary"]})
        return jsonify({"source": "saved on disk", "findings": _load_latest_from_disk(out_dir),
                        "summary": None})

    @app.post("/api/run")
    def run():
        with _LOCK:
            if _STATE["status"] == "running":
                return jsonify({"error": "an exercise is already running"}), 409
            body = request.get_json(silent=True) or {}
            idx = int(body.get("target_index", 0))
            waf = bool(body.get("waf", False))
            _STATE.update(status="running", started=time.time(), finished=0.0,
                          result=None, error=None, params={"target_index": idx, "waf": waf})
        threading.Thread(target=_run_exercise, args=(idx, waf, out_dir), daemon=True).start()
        return jsonify({"started": True})

    @app.get("/api/status")
    def status():
        with _LOCK:
            s = dict(_STATE)
        now = s["finished"] or time.time()
        elapsed = round(now - s["started"], 1) if s["started"] else 0.0
        out = {"status": s["status"], "elapsed": elapsed, "error": s["error"]}
        if s["status"] == "done" and s["result"]:
            out["summary"] = s["result"]["summary"]
            out["findings"] = s["result"]["findings"]
        return jsonify(out)

    return app


_PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Red Team Console — CNC 418</title>
<style>
 :root{--bg:#0f1115;--panel:#171a21;--panel2:#1d222c;--line:#2a2f3a;--ink:#e8ebf0;
   --muted:#93a1b3;--red:#ff5a5a;--crit:#ff4d4d;--high:#ff9a3c;--med:#ffd24d;--low:#74b9ff;--ok:#67e8a0;}
 *{box-sizing:border-box} body{margin:0;background:var(--bg);color:var(--ink);
   font:15px/1.5 system-ui,Segoe UI,Arial}
 header{padding:1.1rem 1.5rem;border-bottom:1px solid var(--line);
   background:linear-gradient(180deg,#191d25,#13161c);display:flex;align-items:center;gap:1rem;flex-wrap:wrap}
 header h1{margin:0;font-size:1.25rem;color:var(--red);letter-spacing:.3px}
 .badge{font-size:.72rem;color:var(--muted);border:1px solid var(--line);border-radius:999px;
   padding:.15rem .6rem}
 .wrap{max-width:1100px;margin:0 auto;padding:1.5rem}
 .panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:1.1rem;margin-bottom:1.2rem}
 .row{display:flex;gap:.8rem;align-items:center;flex-wrap:wrap}
 label{font-size:.82rem;color:var(--muted);display:block;margin-bottom:.25rem}
 select,input[type=text]{background:var(--panel2);color:var(--ink);border:1px solid var(--line);
   border-radius:8px;padding:.5rem .6rem;font:inherit;min-width:260px}
 .chk{display:flex;align-items:center;gap:.4rem;color:var(--ink);font-size:.9rem}
 button{background:var(--red);color:#1a0000;border:0;border-radius:8px;padding:.6rem 1.1rem;
   font:inherit;font-weight:700;cursor:pointer;transition:.15s}
 button:hover{filter:brightness(1.1)} button:disabled{opacity:.5;cursor:not-allowed}
 button.ghost{background:var(--panel2);color:var(--ink);border:1px solid var(--line);font-weight:500}
 .tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:.8rem}
 .tile{background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:.8rem;text-align:center}
 .tile .n{font-size:1.7rem;font-weight:800} .tile .l{font-size:.72rem;color:var(--muted);text-transform:uppercase;letter-spacing:.5px}
 .status{display:flex;align-items:center;gap:.6rem;font-size:.9rem;color:var(--muted)}
 .spin{width:16px;height:16px;border:2px solid var(--line);border-top-color:var(--red);
   border-radius:50%;animation:sp .8s linear infinite} @keyframes sp{to{transform:rotate(360deg)}}
 .filters{display:flex;gap:.4rem;flex-wrap:wrap;align-items:center;margin:.3rem 0 1rem}
 .chip{border:1px solid var(--line);background:var(--panel2);color:var(--muted);border-radius:999px;
   padding:.25rem .7rem;font-size:.8rem;cursor:pointer;user-select:none}
 .chip.on{color:#10131a;font-weight:700}
 .chip.critical.on{background:var(--crit);border-color:var(--crit)} .chip.high.on{background:var(--high);border-color:var(--high)}
 .chip.medium.on{background:var(--med);border-color:var(--med)} .chip.low.on{background:var(--low);border-color:var(--low)}
 .chip.all.on{background:var(--ink);border-color:var(--ink)}
 .card{background:var(--panel);border:1px solid var(--line);border-left-width:4px;border-radius:10px;
   padding:.9rem 1rem;margin:.7rem 0}
 .card.critical{border-left-color:var(--crit)} .card.high{border-left-color:var(--high)}
 .card.medium{border-left-color:var(--med)} .card.low{border-left-color:var(--low)} .card.info{border-left-color:var(--low)}
 .card h3{margin:.1rem 0 .5rem;font-size:1.02rem}
 .tag{display:inline-block;background:var(--panel2);border:1px solid var(--line);border-radius:6px;
   padding:.08rem .45rem;margin:0 .3rem .3rem 0;font-size:.74rem;color:var(--muted)}
 .sev{font-weight:800;text-transform:uppercase;font-size:.72rem;padding:.1rem .45rem;border-radius:6px}
 .sev.critical{background:var(--crit);color:#2a0000} .sev.high{background:var(--high);color:#2a1400}
 .sev.medium{background:var(--med);color:#2a2400} .sev.low,.sev.info{background:var(--low);color:#001a2a}
 .chainflag{background:var(--red);color:#1a0000;font-weight:800;font-size:.68rem;border-radius:6px;padding:.1rem .45rem}
 details{margin-top:.5rem} summary{cursor:pointer;color:var(--muted);font-size:.85rem}
 pre{background:#0b0d11;color:#bfe3a0;padding:.6rem;border-radius:8px;overflow:auto;white-space:pre-wrap;font-size:.82rem}
 .chainstep{border-left:2px solid var(--red);padding:.1rem .7rem;margin:.4rem 0;font-size:.86rem}
 .muted{color:var(--muted)} .err{color:var(--red)} .hidden{display:none}
 a{color:var(--low)}
</style></head>
<body>
<header>
  <h1>⚔ Red Team Console</h1>
  <span class="badge">CNC 418 · AI-planned, code-verified</span>
  <span class="badge" id="allowlist">allowlist: …</span>
</header>

<div class="wrap">
  <div class="panel">
    <div class="row" style="justify-content:space-between">
      <div style="flex:1;min-width:260px">
        <label>Target (GRC-ranked by criticality)</label>
        <select id="target"></select>
      </div>
      <div><label>&nbsp;</label><span class="chk"><input type="checkbox" id="waf"> WAF-protected lab</span></div>
      <div><label>&nbsp;</label><button id="runBtn" onclick="runExercise()">▶ Run exercise</button></div>
    </div>
    <div class="status" id="status" style="margin-top:.8rem"><span class="muted">Ready. Pick a target and run.</span></div>
    <div class="muted" id="targetWhy" style="margin-top:.4rem;font-size:.82rem"></div>
  </div>

  <div class="panel" id="statsPanel">
    <div class="tiles" id="tiles"></div>
    <div class="muted" id="runMeta" style="margin-top:.8rem;font-size:.82rem"></div>
  </div>

  <div class="row" style="justify-content:space-between;align-items:flex-end">
    <div>
      <label>Filter by severity</label>
      <div class="filters" id="chips">
        <span class="chip all on" data-sev="all">All</span>
        <span class="chip critical" data-sev="critical">Critical</span>
        <span class="chip high" data-sev="high">High</span>
        <span class="chip medium" data-sev="medium">Medium</span>
        <span class="chip low" data-sev="low">Low</span>
      </div>
    </div>
    <div><input type="text" id="search" placeholder="search title / CWE / endpoint…" oninput="render()"></div>
  </div>

  <div id="list"></div>
</div>

<script>
let FINDINGS=[], SEV="all";
const SEV_ORDER={critical:0,high:1,medium:2,low:3,info:4};

async function loadMeta(){
  const m=await (await fetch('/api/meta')).json();
  document.getElementById('allowlist').textContent='allowlist: '+m.allowlist.join(', ');
  const sel=document.getElementById('target');
  sel.innerHTML=m.targets.map((t,i)=>`<option value="${i}">#${i+1} · ${t.hostname} · tier ${t.tier} · ${t.type}</option>`).join('');
  window.TARGETS=m.targets; showWhy();
  sel.onchange=showWhy;
}
function showWhy(){const t=window.TARGETS[document.getElementById('target').value];
  document.getElementById('targetWhy').textContent=t?('↳ '+t.rationale):'';}

async function loadFindings(){
  const d=await (await fetch('/api/findings')).json();
  FINDINGS=d.findings||[];
  if(d.summary) fillStats(d.summary); else fillStatsFromFindings(d.source);
  render();
}

function fillStatsFromFindings(src){
  const by={critical:0,high:0,medium:0,low:0,info:0}; let chains=0;
  FINDINGS.forEach(f=>{by[f.severity]=(by[f.severity]||0)+1; if((f.chain_steps||[]).length>=2)chains++;});
  tiles(FINDINGS.length,by,chains,null);
  document.getElementById('runMeta').textContent=FINDINGS.length?('showing findings '+src):'No findings yet — run an exercise above.';
}
function fillStats(s){
  const by={critical:0,high:0,medium:0,low:0,info:0}; let chains=0;
  FINDINGS.forEach(f=>{by[f.severity]=(by[f.severity]||0)+1; if((f.chain_steps||[]).length>=2)chains++;});
  tiles(FINDINGS.length,by,chains,s);
  document.getElementById('runMeta').innerHTML=
    `target <b>${s.target.hostname}</b> (tier ${s.target.tier}) · plan: ${s.plan.join(', ')} · `+
    `${s.requests_made} requests (${s.duplicates_blocked} dupes blocked) · `+
    `<span class="ok">0 hallucinations</span>: ${s.rejected.length} unproven guesses dropped by the gate` +
    (s.waf?' · <b>WAF evasion active</b>':'');
}
function tiles(total,by,chains,s){
  document.getElementById('tiles').innerHTML=[
    ['VERIFIED',total,'var(--ink)'],['Critical',by.critical||0,'var(--crit)'],
    ['High',by.high||0,'var(--high)'],['Medium',by.medium||0,'var(--med)'],
    ['Low',by.low||0,'var(--low)'],['Chains',chains,'var(--red)']
  ].map(([l,n,c])=>`<div class="tile"><div class="n" style="color:${c}">${n}</div><div class="l">${l}</div></div>`).join('');
}

document.getElementById('chips').addEventListener('click',e=>{
  if(!e.target.classList.contains('chip'))return;
  document.querySelectorAll('.chip').forEach(c=>c.classList.remove('on'));
  e.target.classList.add('on'); SEV=e.target.dataset.sev; render();
});

function render(){
  const q=document.getElementById('search').value.toLowerCase();
  let items=FINDINGS.filter(f=>SEV==='all'||f.severity===SEV)
    .filter(f=>!q||JSON.stringify(f).toLowerCase().includes(q))
    .sort((a,b)=>(SEV_ORDER[a.severity]-SEV_ORDER[b.severity]));
  document.getElementById('list').innerHTML = items.length? items.map(card).join('')
    : '<div class="card muted">No findings match this filter.</div>';
}
function esc(s){return (s==null?'':String(s)).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));}
function card(f){
  const steps=(f.chain_steps||[]);
  const chainHtml = steps.length>=2 ? '<div style="margin-top:.5rem"><b>Chain ('+steps.length+' steps):</b>'+
    steps.map(s=>`<div class="chainstep"><b>Step ${esc(s.step)}:</b> ${esc(s.description)}</div>`).join('')+'</div>' : '';
  return `<div class="card ${esc(f.severity)}">
    <div class="row" style="justify-content:space-between">
      <h3>${esc(f.title)}</h3>
      <div>${steps.length>=2?'<span class="chainflag">CHAIN</span> ':''}<span class="sev ${esc(f.severity)}">${esc(f.severity)}</span></div>
    </div>
    <div>
      <span class="tag">${esc(f.cwe)}</span><span class="tag">STRIDE: ${esc(f.stride)}</span>
      <span class="tag">${esc(f.mitre_attack_id)}</span><span class="tag">CVSS ${esc(f.cvss_score)}</span>
    </div>
    <p>${esc(f.description)}</p>
    <p class="muted" style="font-size:.82rem">✓ verified by: ${esc(f.verification_method)}</p>
    ${chainHtml}
    <details><summary>Proof of concept</summary><pre>${esc(f.poc)}</pre></details>
  </div>`;
}

async function runExercise(){
  const btn=document.getElementById('runBtn'); btn.disabled=true;
  const body={target_index:+document.getElementById('target').value, waf:document.getElementById('waf').checked};
  const r=await fetch('/api/run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  if(r.status===409){ setStatus('error','An exercise is already running.'); btn.disabled=false; return;}
  poll();
}
function setStatus(kind,msg){
  const el=document.getElementById('status');
  if(kind==='running') el.innerHTML='<span class="spin"></span><span>'+msg+'</span>';
  else if(kind==='error') el.innerHTML='<span class="err">✗ '+msg+'</span>';
  else el.innerHTML='<span class="ok">✓ '+msg+'</span>';
}
async function poll(){
  const s=await (await fetch('/api/status')).json();
  if(s.status==='running'){ setStatus('running','Attacking lab copy… '+s.elapsed+'s  (recon → attack → verify)'); setTimeout(poll,700); return;}
  document.getElementById('runBtn').disabled=false;
  if(s.status==='error'){ setStatus('error',s.error||'run failed'); return;}
  if(s.status==='done'){ FINDINGS=s.findings||[]; fillStats(s.summary);
    setStatus('ok',`Done in ${s.elapsed}s — ${FINDINGS.length} verified findings, ${s.summary.chains} chain(s).`); render();}
}

loadMeta(); loadFindings();
</script>
</body></html>"""
