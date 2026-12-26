"""Gate 3 evidence: duplicates, late events and broken input against a running server."""
import json
import os
import random
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import httpx
from dotenv import load_dotenv

root = Path(__file__).resolve().parents[1]
load_dotenv(root / ".env")
api = httpx.Client(base_url=os.getenv("BASE_URL", "http://127.0.0.1:8000"), timeout=10)
red = {"X-API-Key": os.environ["RED_API_KEY"]}
failures = 0


def check(label, ok):
    global failures
    failures += not ok
    print(f"{datetime.now(timezone.utc):%H:%M:%SZ}  {'PASS' if ok else 'FAIL'}  {label}")


sample = json.loads((root / "fixtures" / "finding_sample.json").read_text(encoding="utf-8"))
asset = sample["asset_id"]
run = api.post("/api/v1/exercises", headers=red,
               json={"name": "chaos", "target_asset_ids": [asset]}).json()["run_id"]
start = datetime(2026, 12, 1, 10, tzinfo=timezone.utc)
events = [{**sample, "finding_id": str(uuid4()), "exercise_run_id": run,
           "detected_at": (start + timedelta(minutes=i)).strftime("%Y-%m-%dT%H:%M:%SZ")}
          for i in range(10)]
traffic = events * 3
random.shuffle(traffic)
codes = [api.post("/api/v1/findings", json=e, headers=red).status_code for e in traffic]
check("30 deliveries (shuffled, each 3 times) created exactly 10", codes.count(201) == 10
      and codes.count(200) == 20)
stored = api.get(f"/api/v1/findings?run_id={run}", headers=red).json()
check("stored in event-time order", [s["detected_at"] for s in stored]
      == [e["detected_at"] for e in events])
broken = api.post("/api/v1/findings", content=b'{"finding_id":',
                  headers={**red, "Content-Type": "application/json"})
check("malformed JSON returns 422", broken.status_code == 422)
times = []
for _ in range(100):
    reply = api.get("/api/v1/assets/profile", headers=red)
    times.append(reply.elapsed.total_seconds() * 1000)
p95 = sorted(times)[94]
check(f"API-01 p95 = {p95:.1f} ms (limit 500 ms)", p95 < 500)


def start_run(n):
    with httpx.Client(base_url=api.base_url, timeout=30) as own:  # one connection per thread
        return own.post("/api/v1/exercises", headers=red,
                        json={"name": f"parallel-{n}", "target_asset_ids": [asset]}).status_code


with ThreadPoolExecutor(32) as pool:
    codes = list(pool.map(start_run, range(100)))
admin = {"X-API-Key": os.environ["ADMIN_API_KEY"]}
report = api.get("/api/v1/admin/audit/verify", headers=admin).json()
check("100 writes at the same moment all succeeded", codes.count(201) == 100)
check(f"audit log is still one unbroken chain ({report['checked']} rows sealed)",
      report["valid"] and report["checked"] >= 100)
sys.exit(1 if failures else 0)
