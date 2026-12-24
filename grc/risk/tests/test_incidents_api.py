"""M10-04: an executed containment lowers residual risk only, and shows before and after."""
import copy
import json
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest
from alembic import command
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from grc.risk.app.ingestion.fixtures import load_finding, load_incident
from grc.risk.app.main import create_app

CISO = {"X-API-Key": "test-grc"}
HOOK = {"X-API-Key": "test-webhook"}
FINDING = load_finding().model_dump(mode="json")
INCIDENT = load_incident().model_dump(mode="json")  # same asset and T1190, block_ip executed
OTHER_ASSET = "a1000000-0000-4000-8000-000000000003"
# By hand, with the finding. Inherent: G-5 (moderate, very_high) = high; I-2 (high, high) = high.
# Residual: G-5 (low, very_high) = moderate; I-2 (moderate, high) = moderate.
INPUTS = {"likelihood_of_initiation_or_occurrence": "moderate",
          "likelihood_of_adverse_impact": "low", "impact": "high"}


def new_risk(client, assess=True, **change):
    body = {"asset_id": FINDING["asset_id"], "title": "Portal data leak",
            "description": "Synthetic", "stride": FINDING["stride"], **change}
    risk_id = client.post("/api/v1/risks", json=body, headers=CISO).json()["risk_id"]
    if assess:
        assess_risk(client, risk_id)
    return risk_id


def assess_risk(client, risk_id):
    return client.post(f"/api/v1/risks/{risk_id}/recalculate", headers=CISO, json={
        "method": "nist_sp_800_30", "inputs": INPUTS, "rationale": "Synthetic"}).json()


def send_finding(client, **change):
    return client.post("/webhooks/finding", json={**FINDING, **change}, headers=HOOK)


def incident(status="executed", **change):
    body = copy.deepcopy(INCIDENT)
    body["containment"]["status"] = status
    if status != "executed":
        body["contained_at"] = None
    return {**body, **change}


def send(client, body=None, headers=HOOK):
    return client.post("/webhooks/incident", json=body or incident(), headers=headers)


def levels(client, risk_id):
    risk = client.get(f"/api/v1/risks/{risk_id}", headers=CISO).json()
    return risk["inherent_level"], risk["residual_level"]


def history(client, risk_id):
    return client.get(f"/api/v1/risks/{risk_id}/history", headers=CISO).json()


@pytest.fixture
def risk(client):
    """Assessed and raised by a finding: inherent and residual are both high."""
    risk_id = new_risk(client)
    assert levels(client, risk_id) == ("low", "low")
    send_finding(client)
    assert levels(client, risk_id) == ("high", "high")
    return risk_id


def test_executed_containment_lowers_residual_only(client, risk):
    reply = send(client)
    assert reply.status_code == 201
    assert reply.json() == {"incident_id": INCIDENT["incident_id"], "result": "created", "changes": [
        {"risk_id": risk, "inherent": "high", "residual_before": "high",
         "residual_after": "moderate"}]}
    assert levels(client, risk) == ("high", "moderate")
    newest = history(client, risk)[0]
    assert newest["inputs"] == INPUTS and newest["role"] == "webhook"
    assert newest["result"]["residual"]["adjustments"] == [{
        "rule": "executed-containment-1", "field": "likelihood_of_initiation_or_occurrence",
        "before": "moderate", "used": "low", "incident_ids": [INCIDENT["incident_id"]]}]


@pytest.mark.parametrize("status", ["pending_approval", "rejected", "failed"])
def test_containment_that_did_not_happen_changes_nothing(client, risk, status):
    [change] = send(client, incident(status)).json()["changes"]
    assert (change["residual_before"], change["residual_after"]) == ("high", "high")
    assert levels(client, risk) == ("high", "high") and len(history(client, risk)) == 2


def test_update_under_the_same_id_is_applied(client, risk):
    send(client, incident("pending_approval"))
    reply = send(client)
    assert reply.status_code == 200 and reply.json()["result"] == "updated"
    assert reply.json()["changes"][0]["residual_after"] == "moderate"
    # The containment turns out to have failed: residual risk goes back up.
    body = incident()
    body["containment"]["status"] = "failed"
    assert send(client, body).json()["changes"][0]["residual_after"] == "high"
    assert levels(client, risk) == ("high", "high")


def test_repeat_has_no_second_effect(client, risk):
    send(client)
    again = send(client)
    assert again.status_code == 200
    assert (again.json()["result"], again.json()["changes"]) == ("duplicate", [])
    send(client, incident(resolved_at="2026-12-01T11:00:00Z"))  # a change, but not of containment
    assert len(history(client, risk)) == 3


def test_late_older_version_is_ignored(client, risk):
    send(client)
    late = send(client, incident("pending_approval"))
    assert late.status_code == 200 and late.json()["result"] == "older_ignored"
    assert levels(client, risk) == ("high", "moderate")
    [stored] = client.get("/api/v1/incidents", headers=CISO).json()
    assert stored["containment_status"] == "executed"


def test_several_containments_lower_by_one_level_only(client, risk):
    send(client)
    send(client, incident(incident_id=str(uuid4())))
    assert levels(client, risk) == ("high", "moderate")
    [change] = history(client, risk)[0]["result"]["residual"]["adjustments"]
    assert change["used"] == "low" and len(change["incident_ids"]) == 2


@pytest.mark.parametrize("order", ["risk finding incident", "risk incident finding",
                                   "incident finding risk", "finding incident risk"])
def test_order_does_not_matter(client, order):
    steps = {"finding": send_finding, "incident": send, "risk": new_risk}
    done = {name: steps[name](client) for name in order.split()}
    assert levels(client, done["risk"]) == ("high", "moderate")


def test_containment_stops_counting_when_the_attack_works_again(client, risk):
    send(client)  # contained at 10:12
    send_finding(client, finding_id=str(uuid4()), detected_at="2026-12-01T10:11:00Z")
    send_finding(client, finding_id=str(uuid4()), detected_at="2026-12-01T10:30:00Z",
                 mitre_attack_id="T1498")  # another technique
    assert levels(client, risk) == ("high", "moderate")
    send_finding(client, finding_id=str(uuid4()), detected_at="2026-12-01T10:30:00Z")
    assert levels(client, risk) == ("high", "high")
    client.post("/ui/login", data={"key": "test-grc"})
    assert "Not counted" in client.get(f"/ui/risks/{risk}").text
    # A newer containment counts again.
    send(client, incident(incident_id=str(uuid4()), contained_at="2026-12-01T10:40:00Z"))
    assert levels(client, risk) == ("high", "moderate")


def test_nul_character_in_a_finding_does_not_block_incidents(client):
    risk_id = new_risk(client)
    send_finding(client, description="a\x00b")
    assert send(client).status_code == 201
    assert levels(client, risk_id) == ("high", "moderate")


def test_only_matching_risks_change(client, risk):
    no_finding = new_risk(client, stride="denial_of_service")
    assert [c["risk_id"] for c in send(client).json()["changes"]] == [risk]
    assert levels(client, no_finding) == ("low", "low")
    other = send(client, incident(incident_id=str(uuid4()), mitre_attack_id="T1498"))
    assert other.json()["changes"] == []
    [waiting] = client.get("/api/v1/incidents?unlinked=true", headers=CISO).json()
    assert waiting["mitre_attack_id"] == "T1498"


def test_ciso_links_by_hand(client):
    risk_id = new_risk(client)
    send(client)
    url, body = f"/api/v1/risks/{risk_id}/incidents", {"incident_id": INCIDENT["incident_id"]}
    # Without a finding: G-5 (low, low) = low; I-2 (low, high) = low, so nothing drops.
    for _ in range(2):
        assert client.post(url, json=body, headers=CISO).json() == {
            "risk_id": risk_id, "inherent": "low", "residual_before": "low",
            "residual_after": "low"}
    assert len(history(client, risk_id)) == 2
    elsewhere = new_risk(client, asset_id=OTHER_ASSET)
    assert client.post(f"/api/v1/risks/{elsewhere}/incidents", json=body,
                       headers=CISO).status_code == 422
    assert client.post(url, json={"incident_id": str(uuid4())}, headers=CISO).status_code == 404


def test_risk_without_an_assessment(client):
    risk_id = new_risk(client, assess=False)
    send_finding(client)
    assert send(client).json()["changes"] == [{
        "risk_id": risk_id, "inherent": None, "residual_before": None, "residual_after": None}]
    assert assess_risk(client, risk_id)["residual_level"] == "moderate"


@pytest.mark.parametrize("change, status", [
    ({"asset_id": str(uuid4())}, 422), ({"extra": 1}, 422), ({"confidence": 2}, 422),
    ({"contained_at": "2026-12-01T09:00:00Z"}, 422), ({"detected_at": "yesterday"}, 422)])
def test_bad_incident_changes_nothing(client, risk, change, status):
    assert send(client, incident(**change)).status_code == status
    assert levels(client, risk) == ("high", "high")
    assert client.get("/api/v1/incidents", headers=CISO).json() == []


def test_incident_cannot_move_to_another_asset(client):
    send(client)
    assert send(client, incident(asset_id=OTHER_ASSET)).status_code == 409


@pytest.mark.parametrize("key, status", [(None, 401), ("wrong", 401), ("test-blue", 403),
                                         ("test-grc", 403), ("test-admin", 201)])
def test_who_may_send_incidents(client, key, status):
    assert send(client, headers={"X-API-Key": key} if key else {}).status_code == status


def test_everything_is_audited(client, risk):
    send(client)
    send(client, incident("pending_approval"))
    rows = client.get("/api/v1/audit-log", headers=CISO).json()
    assert [row["action"] for row in rows[:4]] == [
        "incident.ignore_older", "risk.assess", "incident.created", "risk.link_incident"]


def test_events_arriving_together(client):
    """Findings, incidents and repeats at once: the last row must know all of them."""
    risk_id = new_risk(client)
    ids = [str(uuid4()) for _ in range(6)]
    jobs = [(send_finding, {"finding_id": i}) for i in ids[:3]]
    jobs += [(lambda c, **k: send(c, incident(**k)), {"incident_id": i}) for i in ids[3:]]
    with ThreadPoolExecutor(8) as pool:
        codes = list(pool.map(lambda job: job[0](client, **job[1]).status_code, jobs * 2))
    assert sorted(codes) == [200] * 6 + [201] * 6
    assert levels(client, risk_id) == ("high", "moderate")
    result = history(client, risk_id)[0]["result"]
    assert set(result["adjustments"][0]["finding_ids"]) == set(ids[:3])
    assert set(result["residual"]["adjustments"][0]["incident_ids"]) == set(ids[3:])


def test_history_from_before_this_stage_still_works(database, alembic_config):
    """An assessment saved by Stage 1 has no residual level and no evidence keys."""
    command.upgrade(alembic_config, "0002")
    risk_id = uuid4()
    stored = risk_id.hex if database.startswith("sqlite") else str(risk_id)
    engine = create_engine(database)
    with engine.begin() as db:
        db.execute(text("INSERT INTO risks (risk_id, asset_id, title, description, risk_owner,"
                        " created_at) VALUES (:r, :a, 'Old', 'Synthetic', 'Owner',"
                        " '2026-12-01 00:00:00')"),
                   {"r": stored, "a": FINDING["asset_id"].replace("-", "")
                    if database.startswith("sqlite") else FINDING["asset_id"]})
        db.execute(text(
            "INSERT INTO risk_assessments (risk_id, method, method_version, inputs, result,"
            " inherent_level, rationale, role, created_at) VALUES (:r, 'nist_sp_800_30',"
            " 'rev1-tables-1', :i, :s, 'low', 'Old', 'ciso', '2026-12-01 00:00:00')"),
            {"r": stored, "i": json.dumps(INPUTS),
             "s": '{"overall_likelihood": "low", "risk_level": "low", "steps": []}'})
    engine.dispose()
    command.upgrade(alembic_config, "head")
    with TestClient(create_app(database)) as client:
        assert levels(client, risk_id) == ("low", None)
        client.post("/ui/login", data={"key": "test-grc"})
        assert "Not calculated" in client.get(f"/ui/risks/{risk_id}").text
        send_finding(client)
        client.post(f"/api/v1/risks/{risk_id}/findings", headers=CISO,
                    json={"finding_id": FINDING["finding_id"]})
        send(client)
        assert levels(client, risk_id) == ("high", "moderate")
