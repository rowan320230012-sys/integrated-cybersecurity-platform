import json
from pathlib import Path
from uuid import uuid4

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
RED = {"X-API-Key": "test-red"}
BLUE = {"X-API-Key": "test-blue"}


def sample(name, **changes):
    return {**json.loads((FIXTURES / name).read_text(encoding="utf-8")), **changes}


def finding(**changes):
    return sample("finding_sample.json", finding_id=str(uuid4()), **changes)


def incident(**changes):
    return sample("incident_sample.json", incident_id=str(uuid4()), **changes)


def send(client, path, body, key):
    return client.post(path, json=body, headers=key)


def test_finding_is_stored_once(client):
    body = finding()
    assert send(client, "/api/v1/findings", body, RED).status_code == 201
    again = send(client, "/api/v1/findings", body, RED)
    assert again.status_code == 200 and again.json()["created"] == 0
    changed = send(client, "/api/v1/findings", {**body, "title": "other"}, RED)
    assert changed.status_code == 409


def test_bad_findings_are_rejected(client):
    for change, code in [({"verified": False}, "UNVERIFIED_FINDING"),
                         ({"verification_method": " "}, "UNVERIFIED_FINDING"),
                         ({"asset_id": str(uuid4())}, "UNKNOWN_ASSET"),
                         ({"exercise_run_id": str(uuid4())}, "UNKNOWN_RUN"),
                         ({"detected_at": "2026-12-01T12:00:00+02:00"}, "VALIDATION_ERROR")]:
        reply = send(client, "/api/v1/findings", finding(**change), RED)
        assert reply.status_code == 422 and reply.json()["error"]["code"] == code


def test_sarif_accepted_and_invalid_sarif_rejected(client):
    assert send(client, "/api/v1/findings", sample("findings_sample.sarif"), RED).status_code == 201
    bad = send(client, "/api/v1/findings", {"version": "2.1.0", "runs": [{}]}, RED)
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "INVALID_SARIF"


def test_incident_metrics_duplicate_and_update(client):
    body = incident()
    first = send(client, "/api/v1/incidents", body, BLUE).json()
    assert first["incident"]["mttd_sec"] == 90 and first["incident"]["mttc_sec"] == 390
    assert send(client, "/api/v1/incidents", body, BLUE).status_code == 200
    url = f"/api/v1/incidents/{body['incident_id']}"
    done = client.patch(url, json={"resolved_at": "2026-12-01T10:35:30Z"}, headers=BLUE).json()
    assert done["incident"]["mttr_sec"] == 1800


def test_incident_rules(client):
    early = incident(contained_at="2026-12-01T09:00:00Z")
    assert send(client, "/api/v1/incidents", early, BLUE).status_code == 422
    empty = incident()
    empty["xai_explanation"]["evidence"] = []
    assert send(client, "/api/v1/incidents", empty, BLUE).status_code == 422
    assert send(client, "/api/v1/incidents", incident(), RED).status_code == 403


def test_timeline_orders_late_arrivals(client):
    asset = sample("finding_sample.json")["asset_id"]
    run = send(client, "/api/v1/exercises", {"name": "t", "target_asset_ids": [asset]},
               RED).json()["run_id"]
    later = incident(exercise_run_id=run)
    earlier = finding(exercise_run_id=run, detected_at="2026-12-01T10:00:00Z")
    send(client, "/api/v1/incidents", later, BLUE)
    send(client, "/api/v1/findings", earlier, RED)
    events = client.get(f"/api/v1/exercises/{run}/timeline", headers=BLUE).json()
    assert [e["type"] for e in events] == ["finding", "incident"]


def test_chain_step_accepts_optional_request_and_observation(client):
    """Red sends what it did and what came back for each step (DEP-01 proposal 1)."""
    from shared.models.finding import ChainStep
    step = ChainStep.model_validate({"step": 1, "description": "debug page", "request": "GET /api/debug",
                                     "observation": "alg=none accepted"})
    assert step.request == "GET /api/debug" and step.observation == "alg=none accepted"
    assert ChainStep.model_validate({"step": 2, "description": "old shape"}).request is None
