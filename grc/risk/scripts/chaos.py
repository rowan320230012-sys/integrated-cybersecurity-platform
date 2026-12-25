"""Gate 3 evidence for M10: disturb a running GRC risk service and check that nothing breaks.

    python -m grc.risk.scripts.chaos [http://127.0.0.1:8005]

It ADDS synthetic rows (their titles start with CHAOS) to that server's database, and they stay
there. Use a throwaway database, not the one of your demo. It needs GRC_API_KEY and ADMIN_API_KEY.
"""
import json
import os
import random
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit
from uuid import uuid4

import httpx

import grc.risk.app.config  # noqa: F401  (reads .env)
from grc.risk.app.ingestion.fixtures import load_finding, load_incident

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8005").rstrip("/")
CISO = {"X-API-Key": os.environ["GRC_API_KEY"]}
HOOK = {"X-API-Key": os.environ["ADMIN_API_KEY"]}  # stands in for the webhook key
api = httpx.Client(base_url=BASE, timeout=30)
START = datetime(2026, 12, 1, 10, tzinfo=timezone.utc)
failures = 0


def check(label: str, ok: bool, seen="") -> None:
    global failures
    failures += not ok
    print(f"{datetime.now(timezone.utc):%H:%M:%SZ}  {'PASS' if ok else 'FAIL'}  {label}"
          + ("" if ok else f"  (saw: {seen})"), flush=True)


def finding(minute: int = 0, **change) -> dict:
    # Technique T1499, so the sample incident of the demo does not match these findings.
    return {**load_finding().model_dump(mode="json"), "finding_id": str(uuid4()),
            "title": "CHAOS finding (synthetic)", "mitre_attack_id": "T1499",
            "detected_at": (START + timedelta(minutes=minute)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            **change}


def send(body: dict, kind: str = "finding", headers=HOOK) -> httpx.Response:
    return api.post(f"/webhooks/{kind}", json=body, headers=headers)


def raw_request(body: dict, part: float = 1.0) -> socket.socket:
    """Send a request by hand, whole or cut short, and do not wait for the answer."""
    data = json.dumps(body).encode()
    address = urlsplit(BASE)
    head = (f"POST /webhooks/finding HTTP/1.1\r\nHost: {address.netloc}\r\n"
            f"X-API-Key: {HOOK['X-API-Key']}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(data)}\r\n\r\n").encode()
    link = socket.create_connection((address.hostname, address.port or 80), timeout=10)
    link.sendall(head + data[:int(len(data) * part)])
    return link


def risk_now() -> tuple[dict, list]:
    return (api.get(f"/api/v1/risks/{risk_id}", headers=CISO).json(),
            api.get(f"/api/v1/risks/{risk_id}/history", headers=CISO,
                    params={"limit": 100}).json())


risk_id = api.post("/api/v1/risks", headers=CISO, json={
    "asset_id": finding()["asset_id"], "title": f"CHAOS risk {uuid4().hex[:8]}",
    "description": "Synthetic", "stride": finding()["stride"]}).json()["risk_id"]
api.post(f"/api/v1/risks/{risk_id}/recalculate", headers=CISO, json={
    "method": "nist_sp_800_30", "rationale": "Synthetic",
    "inputs": {"likelihood_of_initiation_or_occurrence": "moderate",
               "likelihood_of_adverse_impact": "low", "impact": "high"}})
rows_before = len(risk_now()[1])

# 1. Duplicates, out of order, eight senders at once
events = [finding(minute) for minute in range(10)]
traffic = events * 3
random.shuffle(traffic)
with ThreadPoolExecutor(8) as pool:
    codes = [reply.status_code for reply in pool.map(send, traffic)]
check("30 deliveries (shuffled, each 3 times, 8 at once) store exactly 10",
      (codes.count(201), codes.count(200)) == (10, 20), codes)
risk, rows = risk_now()
check("each finding changed the risk history once", len(rows) - rows_before == 10,
      len(rows) - rows_before)
check("inherent risk is high", risk["inherent_level"] == "high", risk["inherent_level"])

# 2. The sender times out: it hangs up without reading the answer, then retries
lost = [finding(20 + n) for n in range(5)]
for body in lost:
    raw_request(body).close()
codes = [send(body).status_code for body in lost for _ in range(2)]
check("retries after a timeout are accepted", set(codes) <= {200, 201}, codes)
check("and still count once", len(risk_now()[1]) - rows_before == 15,
      len(risk_now()[1]) - rows_before)

# 3. Slow senders that never finish must not block the others
slow = [raw_request(finding(30), part=0.5) for _ in range(50)]
started = time.perf_counter()
code = send(finding(31)).status_code
seconds = time.perf_counter() - started
check("50 unfinished requests do not block a new finding (limit 3 s, as in M01)",
      code == 201 and seconds < 3, f"{code} after {seconds:.1f} s")
for link in slow:
    link.close()
check("an unfinished request changes nothing", len(risk_now()[1]) - rows_before == 16,
      len(risk_now()[1]) - rows_before)

# 4. A containment, and then an older version of the same incident arrives late
done = {**load_incident().model_dump(mode="json"), "incident_id": str(uuid4()),
        "mitre_attack_id": "T1499", "contained_at": "2026-12-01T11:00:00Z",
        "alert_type": "CHAOS incident (synthetic)"}
old = {**done, "contained_at": None, "containment": {**done["containment"], "status": "pending_approval"}}
reply = send(done, "incident")
contained, _ = risk_now()
check("a containment lowers residual risk only", reply.status_code == 201
      and contained["residual_level"] == "moderate" and contained["inherent_level"] == "high",
      reply.text)
reply = send(old, "incident")
after, _ = risk_now()
check("a late older version does not undo it", reply.json().get("result") == "older_ignored"
      and after["residual_level"] == contained["residual_level"], reply.text)

# 5. Bad input is refused with a clear code
json_type = {**HOOK, "Content-Type": "application/json"}
for label, reply, wanted in [
        ("broken JSON", api.post("/webhooks/finding", content=b'{"finding_id":',
                                 headers=json_type), 422),
        ("an unverified finding", send(finding(verified=False)), 422),
        ("an unknown asset", send(finding(asset_id=str(uuid4()))), 422),
        ("a known ID with other content", send({**events[0], "title": "CHAOS changed"}), 409),
        ("a wrong key", send(finding(), headers={"X-API-Key": "wrong"}), 401)]:
    check(f"{label} gives {wanted}", reply.status_code == wanted, reply.text)
check("none of it changed the risk", risk_now()[0]["inherent_level"] == "high"
      and len(risk_now()[1]) - rows_before == 17, len(risk_now()[1]) - rows_before)
check("the service is still healthy", api.get("/health").status_code == 200)
sys.exit(1 if failures else 0)
