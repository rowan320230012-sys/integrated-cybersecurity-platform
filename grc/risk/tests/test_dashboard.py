"""The dashboard, the demo story, and the hand-over file for the compliance part."""
import json

import pytest
from sqlalchemy import create_engine, text

from grc.risk.app.ingestion.fixtures import load_finding, load_incident
from grc.risk.app.schemas.compliance import RiskExport
from grc.risk.scripts.demo_data import Demo
from grc.risk.tests.test_compliance_link import upload
from grc.risk.tests.test_treatments import EXCEPTION, SIGN

CISO, HOOK = {"X-API-Key": "test-grc"}, {"X-API-Key": "test-webhook"}
LINK = {"X-API-Key": "test-compliance"}
EVIDENCE = "/api/v1/compliance/evidence"
FINDING = load_finding().model_dump(mode="json")
INCIDENT = load_incident().model_dump(mode="json")


@pytest.fixture(autouse=True)
def not_configured(monkeypatch):
    monkeypatch.delenv("COMPLIANCE_URL", raising=False)


def board(client) -> dict:
    return client.get("/api/v1/dashboard", headers=CISO).json()


def to_do(client) -> dict:
    return {t["id"]: t["count"] for t in board(client)["to_do"] if t["count"]}


def handed(client) -> dict:
    reply = client.get(EVIDENCE, headers=LINK)
    assert reply.status_code == 200, reply.text
    RiskExport.model_validate(reply.json())
    return reply.json()


def test_an_empty_register(client):
    d = board(client)
    assert (d["risks"], d["methods"]) == (0, [])
    assert set(to_do(client)) == {"plan"}  # the registry has systems, but no plan was written
    assert handed(client)["risks"] == []


def test_the_demo_story(client):
    lines = []
    Demo(client, "test-grc", "test-admin").run(lambda *words: lines.append(" ".join(words)))
    assert "inherent high" in lines[2] and "residual moderate" in lines[3], lines
    assert "Policy exception: signed" in lines
    d = board(client)
    assert d["risks"] == 5 and d["not_assessed"] == 0
    assert {m["method"]: m["risks"] for m in d["methods"]} == {"nist_sp_800_30": 3, "cramm": 2}
    for m in d["methods"]:
        assert sum(x["inherent"] for x in m["levels"]) == m["risks"]
        assert sum(x["residual"] for x in m["levels"]) + m["residual_not_calculated"] == m["risks"]
    count = to_do(client)
    assert count["breach_soon"] == count["approval"] == count["finding"] == count["vendor"] == 1
    assert count["service"] == 1 and count["control"] > 0 and "seal_broken" not in count
    with pytest.raises(RuntimeError, match="not empty"):
        Demo(client, "test-grc", "test-admin").run(lambda *_: None)

    data = handed(client)
    portal = next(r for r in data["risks"] if r["hostname"] == "web-portal-01")
    assert portal["control_ids"] == ["CTL-11", "CTL-12"]
    assert portal["treatments"] == [{"strategy": "mitigate", "state": "PLANNED"}]
    assert data["policy_exceptions"][0]["policy"] == "POL-ACCESS"

    client.post("/ui/login", data={"key": "test-grc"})
    page = client.get("/ui/dashboard").text
    assert "Breach notices close to their deadline" in page and "CRAMM" in page
    case = client.get(
        "/api/v1/breaches", headers=CISO).json()[0]["case_id"]
    page = client.get(f"/ui/breaches/{case}").text
    assert "CTL-10: Breach notification procedure" in page  # serves EGYPT-PDPL Art. 7
    assert "POL-ACCESS" in client.get("/ui/exceptions/new").text
    file = client.get("/ui/compliance/risk_export.json")
    assert json.loads(file.content)["risks"] == data["risks"]
    assert "attachment" in file.headers["content-disposition"]


def test_evidence_with_the_patch_result(client):
    client.post("/webhooks/finding", json=FINDING, headers=HOOK)
    client.post("/webhooks/incident", json=INCIDENT, headers=HOOK)
    data = handed(client)
    assert data["schema"].startswith("risk-export/0.1") and "format" not in data
    assert data["findings"] == [{"finding": FINDING, "patch_status": None}]
    assert data["incidents"] == [INCIDENT]
    reply = client.post(f"/api/v1/findings/{FINDING['finding_id']}/patch", headers=CISO, json={
        "result": "verified", "checked_at": "2026-12-20T10:00:00Z", "evidence": "Synthetic retest"})
    assert reply.status_code == 201, reply.text
    assert handed(client)["findings"][0]["patch_status"] == "verified"


def test_only_signed_exceptions_are_handed_over(client):
    row = client.post("/api/v1/policy-exceptions", json=EXCEPTION, headers=CISO).json()
    assert handed(client)["policy_exceptions"] == []
    client.post(f"/api/v1/approvals/{row['approval_id']}/decision", json=SIGN, headers=CISO)
    assert [e["policy"] for e in handed(client)["policy_exceptions"]] == [EXCEPTION["policy"]]


def test_the_link_key_reads_one_file_only(client):
    assert client.get(EVIDENCE).status_code == 401
    for key, status in (("test-red", 403), ("test-blue", 403), ("test-webhook", 401), ("x", 401),
                        ("test-grc", 200), ("test-admin", 200)):
        assert client.get(EVIDENCE, headers={"X-API-Key": key}).status_code == status, key
    for path in ("/risks", "/compliance", "/dashboard", "/audit-log", "/findings"):
        assert client.get(f"/api/v1{path}", headers=LINK).status_code == 401
    assert client.post("/webhooks/finding", json=FINDING, headers=LINK).status_code == 401
    assert client.post("/ui/login", data={"key": "test-compliance"}).status_code == 401


def test_without_a_link_key_only_people_can_read(client, monkeypatch):
    monkeypatch.setenv("GRC_COMPLIANCE_KEY", "")
    assert client.get(EVIDENCE, headers={"X-API-Key": ""}).status_code == 401
    assert client.get(EVIDENCE, headers=LINK).status_code == 401


def test_weak_controls_leave_the_list_when_a_risk_covers_them(client):
    upload(client)
    before = to_do(client)["control"]
    risk = client.post("/api/v1/risks", headers=CISO, json={
        "asset_id": FINDING["asset_id"], "title": "T", "description": "D"}).json()["risk_id"]
    client.post(f"/api/v1/risks/{risk}/controls", json={"control_id": "CTL-11"}, headers=CISO)
    assert to_do(client)["control"] == before - 1
    assert board(client)["not_assessed"] == 1


def test_after_action_advice_is_handed_over(client, database):
    assert handed(client)["policy_recommendations"] == []
    solved = {**INCIDENT, "resolved_at": INCIDENT["contained_at"]}
    client.post("/webhooks/incident", json=solved, headers=HOOK)
    review = f"/api/v1/incidents/{INCIDENT['incident_id']}/aar"
    first = client.post(review, headers=CISO, json={})
    assert first.status_code == 201, first.text
    last = client.post(review, headers=CISO, json={}).json()
    given = handed(client)["policy_recommendations"]
    assert {g["aar_id"] for g in given} == {last["aar_id"]}  # the newest version only
    assert {g["review_status"] for g in given} == {"DRAFT"}
    assert [g["recommendation"] for g in given] == [
        r["recommendation"] for r in last["content"]["recommendations"]]
    reply = client.post(f"/api/v1/aars/{last['aar_id']}/sign", headers=CISO, json={
        "signer_name": "CISO (synthetic)", "rationale": "Agreed"})
    assert reply.status_code == 200, reply.text
    assert {g["review_status"] for g in handed(client)["policy_recommendations"]} == {"SIGNED"}
    engine = create_engine(database)
    with engine.begin() as db:
        db.execute(text("UPDATE after_action_reviews SET signer_name = 'Someone' WHERE seal IS NOT NULL"))
    engine.dispose()
    assert handed(client)["policy_recommendations"] == []  # a changed review is not passed on


def test_the_compliance_part_knows_our_policy_names():
    theirs = pytest.importorskip("grc.compliance.analysis").RISK_POLICY_NAMES
    from grc.risk.app.domain.aar import RULES
    ours = {policy for policy, _ in RULES["recommendations"].values()}
    assert set(theirs) <= ours
    assert ours - set(theirs) == {"Business continuity policy", "Supplier security policy"}
