"""M10-03: a verified finding raises inherent risk, once, and only where it belongs."""
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest

from grc.risk.app.ingestion.fixtures import load_finding, load_sarif_findings

CISO = {"X-API-Key": "test-grc"}
HOOK = {"X-API-Key": "test-webhook"}
FINDING = load_finding().model_dump(mode="json")  # information_disclosure on web-portal-01
INPUTS = {"likelihood_of_initiation_or_occurrence": "moderate",
          "likelihood_of_adverse_impact": "low", "impact": "high"}
# By hand. Before: G-5 (moderate, low) = low; I-2 (low, high) = low.
# After: G-5 (moderate, very_high) = high; I-2 (high, high) = high.


def new_risk(client, assess=True, **change):
    body = {"asset_id": FINDING["asset_id"], "title": "Portal data leak",
            "description": "Synthetic", "stride": FINDING["stride"], **change}
    risk_id = client.post("/api/v1/risks", json=body, headers=CISO).json()["risk_id"]
    if assess:
        assess_risk(client, risk_id)
    return risk_id


def assess_risk(client, risk_id, **inputs):
    return client.post(f"/api/v1/risks/{risk_id}/recalculate", headers=CISO, json={
        "method": "nist_sp_800_30", "inputs": {**INPUTS, **inputs}, "rationale": "Synthetic"}).json()


def send(client, headers=HOOK, **change):
    return client.post("/webhooks/finding", json={**FINDING, **change}, headers=headers)


def history(client, risk_id):
    return client.get(f"/api/v1/risks/{risk_id}/history", headers=CISO).json()


def level(client, risk_id):
    return client.get(f"/api/v1/risks/{risk_id}", headers=CISO).json()["inherent_level"]


def test_finding_raises_inherent_risk(client):
    risk_id = new_risk(client)
    assert level(client, risk_id) == "low"
    reply = send(client)
    assert reply.status_code == 201
    assert reply.json()["changes"] == [{"risk_id": risk_id, "before": "low", "after": "high"}]
    newest, first = history(client, risk_id)
    assert newest["inputs"] == first["inputs"] == INPUTS  # what the person chose is kept
    assert newest["role"] == "webhook" and first["result"]["adjustments"] == []
    assert newest["result"]["adjustments"] == [{
        "rule": "verified-finding-1", "field": "likelihood_of_adverse_impact", "chosen": "low",
        "used": "very_high", "finding_ids": [FINDING["finding_id"]]}]


def test_repeat_has_no_second_effect(client):
    risk_id = new_risk(client)
    send(client)
    again = send(client)
    assert again.status_code == 200 and again.json()["duplicate"] is True
    assert len(history(client, risk_id)) == 2
    assert send(client, title="Other content").status_code == 409


@pytest.mark.parametrize("change, code", [
    ({"verified": False}, "UNVERIFIED_FINDING"), ({"verification_method": " "}, "UNVERIFIED_FINDING"),
    ({"asset_id": str(uuid4())}, "UNKNOWN_ASSET"), ({"stride": "magic"}, "VALIDATION_ERROR"),
    ({"extra": 1}, "VALIDATION_ERROR"), ({"detected_at": "2026-12-01T10:05:00"}, "VALIDATION_ERROR"),
])
def test_bad_finding_changes_nothing(client, change, code):
    risk_id = new_risk(client)
    reply = send(client, **change)
    assert reply.status_code == 422 and reply.json()["error"]["code"] == code
    assert level(client, risk_id) == "low"
    assert client.get("/api/v1/findings", headers=CISO).json() == []


def test_only_matching_risks_rise(client):
    other_threat = new_risk(client, stride="denial_of_service")
    no_threat = new_risk(client, stride=None)
    other_asset = new_risk(client, asset_id="a1000000-0000-4000-8000-000000000003")
    assert send(client).json()["changes"] == []
    assert [level(client, r) for r in (other_threat, no_threat, other_asset)] == ["low"] * 3
    [waiting] = client.get("/api/v1/findings?unlinked=true", headers=CISO).json()
    assert waiting["finding_id"] == FINDING["finding_id"]


def test_ciso_links_by_hand(client):
    risk_id = new_risk(client, stride=None)
    send(client)
    url, body = f"/api/v1/risks/{risk_id}/findings", {"finding_id": FINDING["finding_id"]}
    expected = {"risk_id": risk_id, "before": "low", "after": "high"}
    assert client.post(url, json=body, headers=CISO).json() == expected
    assert client.post(url, json=body, headers=CISO).json()["before"] == "high"  # no effect
    assert len(history(client, risk_id)) == 2
    assert client.get("/api/v1/findings?unlinked=true", headers=CISO).json() == []
    elsewhere = new_risk(client, asset_id="a1000000-0000-4000-8000-000000000003")
    assert client.post(f"/api/v1/risks/{elsewhere}/findings", json=body,
                       headers=CISO).status_code == 422
    assert client.post(url, json={"finding_id": str(uuid4())}, headers=CISO).status_code == 404


def test_nul_character_in_a_finding_is_stored(client):
    assert send(client, description="a\x00b").status_code == 201
    [row] = client.get("/api/v1/findings", headers=CISO).json()
    assert row["data"]["description"] == "a\x00b"


@pytest.mark.parametrize("finding_first", [True, False])
def test_order_does_not_matter(client, finding_first):
    if finding_first:
        send(client)
        risk_id = new_risk(client)
    else:
        risk_id = new_risk(client, assess=False)
        assert send(client).json()["changes"] == [
            {"risk_id": risk_id, "before": None, "after": None}]
        assess_risk(client, risk_id)
    assert level(client, risk_id) == "high"


def test_a_new_assessment_keeps_the_evidence(client):
    risk_id = new_risk(client)
    send(client)
    row = assess_risk(client, risk_id, impact="moderate")
    assert row["result"]["adjustments"][0]["used"] == "very_high"


def test_same_weakness_under_another_id_does_not_add_up(client):
    risk_id = new_risk(client)
    send(client)
    second = load_sarif_findings()[0].model_dump(mode="json")
    change = client.post("/webhooks/finding", json=second, headers=HOOK).json()["changes"][0]
    assert (change["before"], change["after"]) == ("high", "high")
    assert len(history(client, risk_id)[0]["result"]["adjustments"][0]["finding_ids"]) == 2


def test_risk_already_at_the_top_keeps_its_level(client):
    risk_id = new_risk(client)
    assess_risk(client, risk_id, likelihood_of_initiation_or_occurrence="very_high",
                likelihood_of_adverse_impact="very_high", impact="very_high")
    change = send(client).json()["changes"][0]
    assert (change["before"], change["after"]) == ("very_high", "very_high")


@pytest.mark.parametrize("key, status", [(None, 401), ("wrong", 401), ("test-red", 403),
                                         ("test-grc", 403), ("test-admin", 201)])
def test_who_may_send_findings(client, key, status):
    assert send(client, headers={"X-API-Key": key} if key else {}).status_code == status


def test_webhook_key_opens_nothing_else(client, monkeypatch):
    assert client.get("/api/v1/findings", headers=HOOK).status_code == 401
    monkeypatch.delenv("GRC_WEBHOOK_KEY")  # not configured: the webhook stays closed
    assert send(client).status_code == 401
    assert send(client, headers={"X-API-Key": ""}).status_code == 401


def test_everything_is_audited(client):
    new_risk(client)
    send(client)
    rows = client.get("/api/v1/audit-log", headers=CISO).json()
    assert [(row["role"], row["action"]) for row in rows[:3]] == [
        ("webhook", "risk.assess"), ("webhook", "risk.link_finding"),
        ("webhook", "finding.receive")]


def test_findings_arriving_together(client):
    risk_id = new_risk(client)
    ids = [str(uuid4()) for _ in range(4)]
    with ThreadPoolExecutor(8) as pool:  # each finding is sent twice at the same time
        codes = list(pool.map(lambda i: send(client, finding_id=i).status_code, ids * 2))
    assert sorted(codes) == [200] * 4 + [201] * 4
    rows = history(client, risk_id)
    assert len(rows) == 5 and level(client, risk_id) == "high"
    assert set(rows[0]["result"]["adjustments"][0]["finding_ids"]) == set(ids)
