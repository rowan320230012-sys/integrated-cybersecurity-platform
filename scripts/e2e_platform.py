"""Finding -> alert -> incident -> risk, against a running shared API and GRC risk part (SRS A-04, integrated mode).

    python scripts/e2e_platform.py

Needs .env with the API keys, GRC_WEBHOOK_KEY and GRC_URL (see docs/integration_guide.md). Synthetic data only.
The Red step sends the sample finding, because the Red engine (M02-M04) is not in this repository.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import httpx
from dotenv import load_dotenv

root = Path(__file__).resolve().parents[1]
load_dotenv(root / ".env")
shared = httpx.Client(base_url=os.getenv("BASE_URL", "http://127.0.0.1:8000"), timeout=10)
risk = httpx.Client(base_url=os.getenv("RISK_BASE_URL", "http://127.0.0.1:8005"), timeout=10)
red, blue, ciso = ({"X-API-Key": os.environ[f"{name}_API_KEY"]} for name in ("RED", "BLUE", "GRC"))
failures = 0


def check(label, ok, detail=""):
    global failures
    failures += not ok
    print(f"{datetime.now(timezone.utc):%H:%M:%SZ}  {'PASS' if ok else 'FAIL'}  {label}  {detail}")


def soc(folder, *command):
    reply = subprocess.run([sys.executable, "-m", "blue.soc", *command, "--out", folder,
                            "--post", str(shared.base_url)], cwd=root, capture_output=True, text=True)
    if reply.returncode:
        print(reply.stdout, reply.stderr)
    return reply.returncode == 0


def wait(question, seconds=20):
    """The shared API sends its notifications every 5 seconds."""
    for _ in range(seconds * 2):
        if answer := question():
            return answer
        time.sleep(0.5)
    return None


def levels(risk_id):
    row = risk.get(f"/api/v1/risks/{risk_id}", headers=ciso).json()
    return row["inherent_level"], row["residual_level"]


finding = json.loads((root / "fixtures" / "finding_sample.json").read_text(encoding="utf-8"))
asset = finding["asset_id"]
created = risk.post("/api/v1/risks", headers=ciso, json={
    "asset_id": asset, "title": f"SQL injection (end-to-end {uuid4().hex[:6]})", "stride": finding["stride"],
    "description": "Synthetic risk for the integration check"})
risk_id = created.json()["risk_id"]
risk.post(f"/api/v1/risks/{risk_id}/recalculate", headers=ciso, json={
    "method": "nist_sp_800_30", "rationale": "Synthetic starting values", "inputs": {
        "likelihood_of_initiation_or_occurrence": "moderate", "likelihood_of_adverse_impact": "low",
        "impact": "high"}}).raise_for_status()
start = levels(risk_id)
print("Risk at the start (inherent, residual):", start)

run = shared.post("/api/v1/exercises", headers=red,
                  json={"name": "end-to-end", "target_asset_ids": [asset]}).json()["run_id"]
now = datetime.now(timezone.utc)
finding |= {"finding_id": str(uuid4()), "exercise_run_id": run,
            "detected_at": (now - timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")}
check("1. shared API accepts the verified finding",
      shared.post("/api/v1/findings", headers=red, json=finding).status_code == 201)
raised = wait(lambda: levels(risk_id)[0] != start[0] and levels(risk_id))
check("2. GRC raises the inherent risk", bool(raised), f"{start[0]} -> {raised and raised[0]}")

with tempfile.TemporaryDirectory() as folder:
    log = Path(folder) / "auth.log"
    lines = [f"{(now - timedelta(seconds=30 - n)).isoformat(timespec='seconds')} dev-wiki-01 sshd[7]: Failed "
             f"password for user{n} from 10.10.2.27 port 4000{n} ssh2: X-Exercise-Run-ID={run}" for n in range(9)]
    log.write_text("# SYNTHETIC\n" + "\n".join(lines) + "\n", encoding="utf-8")
    check("3. Blue detects the attack in the logs and sends an incident",
          soc(folder, "run", "--auth", str(log), "--provenance", "synthetic"))
    spray = [i for i in shared.get(f"/api/v1/incidents?run_id={run}", headers=blue).json()
             if i["alert_type"] == "password_spraying"]
    check("4. the incident is explained", len(spray) == 1 and all(
        spray[0]["xai_explanation"][k] for k in ("top_features", "evidence", "rationale")))
    check("5. a dry run is not reported as executed",
          bool(spray) and spray[0]["containment"]["status"] == "pending_approval",
          spray and spray[0]["containment"]["action"])
    sample = Path(folder) / "finding.json"
    sample.write_text(json.dumps(finding), encoding="utf-8")
    check("6. the finding is retested before and after the virtual patch",
          soc(folder, "patch", "--finding", str(sample), "--by", "SOC lead (synthetic)"))
    patched = [i for i in shared.get(f"/api/v1/incidents?run_id={run}", headers=blue).json()
               if i["mitre_attack_id"] == "T1190"]
    check("7. MTTD, MTTC and MTTR are exported", bool(patched) and all(
        patched[0][k] is not None for k in ("mttd_sec", "mttc_sec", "mttr_sec")))
    repeat = shared.post("/api/v1/incidents", headers=blue, json=patched[0]).status_code if patched else None
    check("8. sending it again changes nothing", repeat == 200)
lowered = wait(lambda: levels(risk_id)[1] != raised[1] and levels(risk_id)) if raised else None
check("9. GRC lowers the residual risk, inherent risk stays", bool(lowered) and lowered[0] == raised[0],
      f"{raised and raised[1]} -> {lowered and lowered[1]}")
timeline = [e["type"] for e in shared.get(f"/api/v1/exercises/{run}/timeline", headers=ciso).json()]
check("10. one timeline shows the finding and the incidents",
      timeline.count("finding") == 1 and timeline.count("incident") >= 2)
audit = {(r["role"], r["action"]) for r in shared.get("/api/v1/admin/audit", headers=ciso).json()}
check("11. the audit log has both teams",
      {("red_operator", "finding.create"), ("soc_analyst", "incident.create")} <= audit)
sys.exit(1 if failures else 0)
