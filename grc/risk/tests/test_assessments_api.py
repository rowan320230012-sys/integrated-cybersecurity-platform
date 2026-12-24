from uuid import uuid4

import pytest
from sqlalchemy.orm import Session

from grc.risk.app.db.models import RiskAssessment

CISO = {"X-API-Key": "test-grc"}
INPUTS = {"likelihood_of_initiation_or_occurrence": "moderate",
          "likelihood_of_adverse_impact": "high", "impact": "high"}
BODY = {"method": "nist_sp_800_30", "inputs": INPUTS, "rationale": "Synthetic example"}


@pytest.fixture
def risk_url(client):
    risk = client.post("/api/v1/risks", headers=CISO, json={
        "asset_id": "a1000000-0000-4000-8000-000000000002", "title": "Portal data leak",
        "description": "Synthetic example"}).json()
    assert risk["inherent_level"] is None
    return f"/api/v1/risks/{risk['risk_id']}"


def test_assessment_is_stored_and_explained(client, risk_url):
    reply = client.post(f"{risk_url}/recalculate", json=BODY, headers=CISO)
    assert reply.status_code == 201
    row = reply.json()
    assert row["inherent_level"] == "moderate" and row["inputs"] == INPUTS
    assert row["result"]["steps"] == [
        {"table": "G-5", "row": "moderate", "column": "high", "result": "moderate"},
        {"table": "I-2", "row": "moderate", "column": "high", "result": "moderate"}]
    assert row["method_version"] == "rev1-tables-1"
    assert client.get(risk_url, headers=CISO).json()["inherent_level"] == "moderate"


def test_history_keeps_every_assessment(client, risk_url):
    first = client.post(f"{risk_url}/recalculate", json=BODY, headers=CISO).json()
    worse = {**BODY, "inputs": {**INPUTS, "impact": "very_high"}}
    second = client.post(f"{risk_url}/recalculate", json=worse, headers=CISO).json()
    assert client.get(f"{risk_url}/history", headers=CISO).json() == [second, first]
    assert client.get(risk_url, headers=CISO).json()["inherent_level"] == "high"
    assert client.get("/api/v1/risks", headers=CISO).json()[0]["inherent_level"] == "high"
    actions = [row["action"] for row in client.get("/api/v1/audit-log", headers=CISO).json()]
    assert actions == ["risk.assess", "risk.assess", "risk.create"]


@pytest.mark.parametrize("body", [
    {**BODY, "method": "cramm"},
    {**BODY, "rationale": " "},
    {**BODY, "inputs": {**INPUTS, "impact": "extreme"}},
    {**BODY, "inputs": {**INPUTS, "impact": 9}},
    {**BODY, "inputs": {"impact": "high"}},
    {**BODY, "risk_level": "very_low"},  # nobody can type the answer
])
def test_invalid_assessment_is_refused(client, risk_url, body):
    assert client.post(f"{risk_url}/recalculate", json=body, headers=CISO).status_code == 422
    assert client.get(f"{risk_url}/history", headers=CISO).json() == []


def test_unknown_risk_and_wrong_role(client, risk_url):
    missing = f"/api/v1/risks/{uuid4()}"
    assert client.post(f"{missing}/recalculate", json=BODY, headers=CISO).status_code == 404
    assert client.get(f"{missing}/history", headers=CISO).status_code == 404
    red = {"X-API-Key": "test-red"}
    assert client.post(f"{risk_url}/recalculate", json=BODY, headers=red).status_code == 403


def test_methods_show_their_tables(client):
    methods = client.get("/api/v1/methodologies", headers=CISO).json()
    assert len(methods) == 6 and all(method["evidence_rules"] for method in methods)
    assert methods[0]["id"] == "nist_sp_800_30" and len(methods[0]["level_of_risk"]["cells"]) == 5


@pytest.mark.parametrize("attack", ["change", "delete"])
def test_history_cannot_be_changed(client, risk_url, attack):
    client.post(f"{risk_url}/recalculate", json=BODY, headers=CISO)
    with Session(client.app.state.engine) as session:
        row = session.query(RiskAssessment).one()
        if attack == "change":
            row.inherent_level = "very_low"
        else:
            session.delete(row)
        with pytest.raises(RuntimeError):
            session.commit()
