"""Fill an EMPTY register with one synthetic story, through the API, for the demo and the dashboard.

    python -m grc.risk.scripts.demo_data [http://127.0.0.1:8005]

It stops if the register already has a risk, and it deletes nothing. All names, costs and events are
invented. It needs GRC_API_KEY and ADMIN_API_KEY. Without GRC_SIGNING_KEY nothing gets signed.
"""
import os
import sys
from datetime import datetime, timedelta, timezone

import httpx

import grc.risk.app.config  # noqa: F401  (reads .env)
from grc.risk.app.config import RISK_ROOT
from grc.risk.app.ingestion.fixtures import load_assets, load_finding, load_incident

ASSETS = {a.hostname: str(a.asset_id) for a in load_assets().values()}
NOW = datetime.now(timezone.utc)
SLA = """1. The vendor will use commercially reasonable efforts to keep high availability.
2. The vendor will restore the service within 30 minutes.
3. The vendor must report a data breach within 24 hours."""


def day(offset: int) -> str:
    return (NOW.date() + timedelta(days=offset)).isoformat()


def nist(first: str, second: str, impact: str) -> dict:
    return {"method": "nist_sp_800_30", "rationale": "Synthetic demo values", "inputs": {
        "likelihood_of_initiation_or_occurrence": first, "likelihood_of_adverse_impact": second,
        "impact": impact}}


def cramm(value: int, threat: str, vulnerability: str) -> dict:
    return {"method": "cramm", "rationale": "Synthetic demo values", "inputs": {
        "asset_value": value, "threat": threat, "vulnerability": vulnerability}}


class Demo:
    def __init__(self, api: httpx.Client, ciso: str, admin: str):
        self.api, self.ciso, self.admin = api, {"X-API-Key": ciso}, {"X-API-Key": admin}

    def send(self, path: str, body: dict | None = None, hook: bool = False, method="POST", **more):
        prefix = "" if hook else "/api/v1"
        reply = self.api.request(method, prefix + path, json=body,
                                 headers=self.admin if hook else self.ciso, **more)
        if reply.status_code not in (200, 201):
            raise RuntimeError(f"{path} answered {reply.status_code}: {reply.text[:300]}")
        return reply.json()

    def risk(self, host: str, title: str, stride: str | None, assessment: dict) -> str:
        risk_id = self.send("/risks", {"asset_id": ASSETS[host], "title": title, "stride": stride,
                                       "description": "Synthetic demo risk"})["risk_id"]
        self.send(f"/risks/{risk_id}/recalculate", assessment)
        return risk_id

    def levels(self, risk_id: str) -> str:
        risk = self.send(f"/risks/{risk_id}", method="GET")
        return f"inherent {risk['inherent_level']}, residual {risk['residual_level']}"

    def compliance(self) -> str:
        """The newest file from the compliance part, or the copy that is kept for demos."""
        if self.api.post("/api/v1/compliance/refresh", headers=self.ciso).status_code == 201:
            return "read from the compliance part"
        sample = (RISK_ROOT / "sample_data" / "compliance_export.json").read_bytes()
        self.send("/compliance/file", files={"file": ("compliance_export.json", sample)})
        return "sample file (the compliance part is off or COMPLIANCE_URL is not set)"

    def run(self, say=print) -> None:
        if self.send("/risks", method="GET"):
            raise RuntimeError("the register is not empty; use a new database for the demo")
        say("Compliance data:", self.compliance())

        portal = self.risk("web-portal-01", "Customer data stolen through the web portal",
                           "information_disclosure", nist("moderate", "low", "high"))
        say("Portal risk, first assessment:", self.levels(portal))
        finding, incident = (x.model_dump(mode="json") for x in (load_finding(), load_incident()))
        self.send("/webhooks/finding", finding, hook=True)
        say("After the verified SQL injection:", self.levels(portal))
        self.send("/webhooks/incident", incident, hook=True)
        say("After the executed containment:", self.levels(portal))

        api_risk = self.risk("mobile-api-01", "Customers read each other's payments",
                             "information_disclosure", nist("moderate", "moderate", "high"))
        self.send("/webhooks/finding", {
            **finding, "finding_id": "f5000000-0000-4000-8000-000000000001",
            "asset_id": ASSETS["mobile-api-01"], "title": "Another customer's payment is readable",
            "description": "The payment number in the address is not checked (synthetic).",
            "cwe": "CWE-639", "poc": "GET /payments/1002 as customer 1001 (synthetic)",
            "verification_method": "two synthetic accounts", "chain_steps": []}, hook=True)
        bot = self.risk("support-bot-01", "Chatbot follows instructions hidden in a message",
                        "tampering", nist("high", "moderate", "moderate"))
        self.send("/webhooks/finding", {  # another type on purpose: a person must link it
            **finding, "finding_id": "f5000000-0000-4000-8000-000000000002",
            "asset_id": ASSETS["support-bot-01"], "title": "Chatbot shows its hidden instructions",
            "description": "A synthetic prompt makes the chatbot print its instructions.",
            "cwe": "CWE-1427", "poc": "Synthetic prompt", "chain_steps": [],
            "verification_method": "repeated three times"}, hook=True)

        files = self.risk("file-srv-01", "Ransomware on the file server", None,
                          cramm(8, "high", "high"))
        cards = self.risk("db-linux-01", "Card data copied from the database", None,
                          cramm(9, "medium", "high"))
        for name, cost, effects in (
                ("Offline backups", 4000, {files: {"vulnerability": "low"}}),
                ("Network separation", 7000, {files: {"threat": "medium"},
                                              cards: {"vulnerability": "medium"}}),
                ("Database monitoring", 5000, {cards: {"vulnerability": "low"}})):
            self.send("/safeguards", {
                "method": "cramm", "strategy": "mitigate", "name": name, "cost": cost,
                "basis": "Synthetic estimate",
                "effects": [{"risk_id": r, "changes": c} for r, c in effects.items()]})
        plan = self.send("/treatments/optimize", {"method": "cramm", "budget": 10000})
        say("Optimizer, budget 10000:", ", ".join(
            s["name"] for s in plan["result"]["safeguards"] if s["chosen"]) or "nothing")

        known = {c["control_id"] for c in self.send("/compliance", method="GET")["controls"]}
        for risk_id, control in ((portal, "CTL-11"), (portal, "CTL-12"), (api_risk, "CTL-01"),
                                 (bot, "CTL-14"), (cards, "CTL-03")):
            if control in known:
                self.send(f"/risks/{risk_id}/controls", {"control_id": control})

        self.send(f"/risks/{portal}/treatments", {
            "strategy": "mitigate", "safeguard": "Parameterised queries", "cost": 5000,
            "responsible": "Dev lead (synthetic)", "due_date": day(30)})
        self.send(f"/risks/{cards}/treatments", {
            "strategy": "transfer", "transfer_type": "cyber_insurance", "cost": 900,
            "third_party": "Insurer (synthetic)", "coverage": "Breach costs only",
            "valid_until": day(300)})
        self.send(f"/risks/{bot}/treatments", {
            "strategy": "accept", "reason": "The chatbot cannot see accounts",
            "valid_until": day(90)})  # stays waiting for the CISO
        exception = self.send("/policy-exceptions", {
            "asset_id": ASSETS["dc-01"], "policy": "POL-ACCESS",
            "reason": "One old service account cannot use a second factor",
            "compensating_controls": "It can sign in from one server only", "valid_until": day(60)})
        signed = self.api.post(
            f"/api/v1/approvals/{exception['approval_id']}/decision", headers=self.ciso,
            json={"decision": "APPROVED", "approver_name": "CISO (synthetic, demo script)",
                  "rationale": "Short and limited"})
        say("Policy exception:", "signed" if signed.status_code == 200 else "not signed, "
            + signed.json()["error"]["code"])

        self.send("/business-services", {
            "name": "Online payments", "owner": "Payments (synthetic)", "criticality_tier": 1,
            "mtd_minutes": 60, "rationale": "Synthetic",
            "asset_ids": [ASSETS["web-portal-01"], ASSETS["mobile-api-01"]]})
        self.send("/recovery-plans", {
            "asset_id": ASSETS["web-portal-01"], "owner": "Operations (synthetic)",
            "backup_interval_minutes": 5, "steps": [
                {"name": "Start the standby server", "phase": "restore", "minutes": 25,
                 "responsible": "Operations"},
                {"name": "Check the last payments", "phase": "resume", "minutes": 10,
                 "responsible": "Finance"}]})
        vendor = self.send("/vendors", {
            "name": "Cloud host (synthetic)", "service": "Hosting", "contact": "Support desk",
            "asset_ids": [ASSETS["web-portal-01"]]})["vendor_id"]
        self.send(f"/vendors/{vendor}/sla", {"source_name": "Synthetic contract", "text": SLA, "terms": {
            "valid_from": day(-100), "valid_until": day(265), "resolution_minutes": 30,
            "breach_notice_minutes": 1440}})
        self.send(f"/incidents/{incident['incident_id']}/breach-clocks", {
            "title": "Customer data may have been read",
            "aware_at": (NOW - timedelta(hours=50)).isoformat(),
            "assessment": {"regimes": ["egypt_pdpl"], "risk_to_people": "risk",
                           "national_security": False, "reason": "Synthetic decision"}})
        self.send(f"/incidents/{incident['incident_id']}/aar", {
            "notes": "Synthetic: the search field had no test"})
        self.compliance()
        waiting = [t for t in self.send("/dashboard", method="GET")["to_do"] if t["count"]]
        say(f"Done. The dashboard shows {len(waiting)} things that need a person.")


if __name__ == "__main__":
    base = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8005").rstrip("/")
    with httpx.Client(base_url=base, timeout=30, trust_env=False) as api:
        try:
            Demo(api, os.environ["GRC_API_KEY"], os.environ["ADMIN_API_KEY"]).run()
        except (RuntimeError, httpx.HTTPError) as error:
            sys.exit(f"Stopped: {error}")
