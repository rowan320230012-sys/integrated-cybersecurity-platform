"""Gate 2 check: API-01 -> API-03 -> API-04 against a running server."""
import json
import os
import sys
from pathlib import Path
from uuid import uuid4

import httpx
from dotenv import load_dotenv

root = Path(__file__).resolve().parents[1]
load_dotenv(root / ".env")
api = httpx.Client(base_url=os.getenv("BASE_URL", "http://127.0.0.1:8000"), timeout=10)


def step(label, method, url, key, ok, body=None):
    reply = api.request(method, url, json=body, headers={"X-API-Key": os.environ[key]})
    passed = reply.status_code == ok
    print(f"{'PASS' if passed else 'FAIL'}  {label}  ({reply.status_code})")
    if not passed:
        sys.exit(reply.text)
    return reply.json()


def sample(name):
    return json.loads((root / "fixtures" / name).read_text(encoding="utf-8"))


asset = step("API-01 read assets", "GET", "/api/v1/assets/profile?hostname=web-portal-01",
             "RED_API_KEY", 200)[0]["asset_id"]
run = step("API-02 start run", "POST", "/api/v1/exercises", "RED_API_KEY", 201,
           {"name": "gate2-smoke", "target_asset_ids": [asset]})["run_id"]
finding = {**sample("finding_sample.json"), "finding_id": str(uuid4()), "exercise_run_id": run}
step("API-03 post finding", "POST", "/api/v1/findings", "RED_API_KEY", 201, finding)
step("API-03 duplicate ignored", "POST", "/api/v1/findings", "RED_API_KEY", 200, finding)
step("API-03 unverified rejected", "POST", "/api/v1/findings", "RED_API_KEY", 422,
     {**finding, "finding_id": str(uuid4()), "verified": False})
incident = {**sample("incident_sample.json"), "incident_id": str(uuid4()), "exercise_run_id": run}
step("API-04 post incident", "POST", "/api/v1/incidents", "BLUE_API_KEY", 201, incident)
events = step("Timeline", "GET", f"/api/v1/exercises/{run}/timeline", "GRC_API_KEY", 200)
print(f"Timeline: {[e['type'] for e in events]}")
