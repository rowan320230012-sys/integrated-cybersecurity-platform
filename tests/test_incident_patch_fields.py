"""Optional incident fields asked for by the GRC part (Q9)."""
import json
from pathlib import Path
from uuid import uuid4

from sqlalchemy.orm import Session

from shared.database import db

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
RED = {"X-API-Key": "test-red"}
BLUE = {"X-API-Key": "test-blue"}


def load(name, **changes):
    return {**json.loads((FIXTURES / name).read_text(encoding="utf-8")), **changes}


def patched(**changes):
    return load("incident_patched_sample.json", incident_id=str(uuid4()), **changes)


def plain(**changes):
    return load("incident_sample.json", incident_id=str(uuid4()), **changes)


def test_incident_with_patch_fields_and_unknown_finding_gives_a_warning(client):
    body = patched()
    reply = client.post("/api/v1/incidents", json=body, headers=BLUE)
    assert reply.status_code == 201
    data = reply.json()
    assert data["incident"]["patch_status"] == "verified"
    assert data["incident"]["personal_data_affected"] is False
    assert any("related_finding_ids" in w for w in data["warnings"])


def test_known_finding_gives_no_warning(client):
    finding = load("finding_sample.json", finding_id=str(uuid4()))
    assert client.post("/api/v1/findings", json=finding, headers=RED).status_code == 201
    reply = client.post("/api/v1/incidents", headers=BLUE,
                        json=patched(related_finding_ids=[finding["finding_id"]]))
    assert reply.status_code == 201
    assert not any("related_finding_ids" in w for w in reply.json()["warnings"])


def test_incident_without_the_new_fields_still_works(client):
    reply = client.post("/api/v1/incidents", json=plain(), headers=BLUE)
    assert reply.status_code == 201
    assert reply.json()["incident"]["patch_status"] is None


def test_patch_fields_must_agree(client):
    for change in ({"patch_status": None},                       # verified time without a status
                   {"patch_verified_at": "2026-12-01T10:00:00Z"},  # before detection
                   {"patch_status": "maybe"},
                   {"related_finding_ids": ["not-a-uuid"]}):
        reply = client.post("/api/v1/incidents", json=patched(**change), headers=BLUE)
        assert reply.status_code == 422, change


def test_patch_result_can_arrive_later_and_updates_are_stamped(client):
    body = plain()
    assert client.post("/api/v1/incidents", json=body, headers=BLUE).status_code == 201
    change = {"patch_status": "verified", "patch_verified_at": "2026-12-01T10:30:00Z",
              "personal_data_affected": True}
    reply = client.patch(f"/api/v1/incidents/{body['incident_id']}", json=change, headers=BLUE)
    assert reply.status_code == 200
    stored = reply.json()["incident"]
    assert stored["patch_status"] == "verified" and stored["personal_data_affected"] is True
    assert stored["updated_at"].endswith("Z")
    listed = client.get("/api/v1/incidents", headers=BLUE).json()
    assert any(i["incident_id"] == body["incident_id"] and i["patch_status"] == "verified"
               for i in listed)


def test_incident_stored_before_the_new_fields_still_counts_as_identical(client):
    body = plain()
    assert client.post("/api/v1/incidents", json=body, headers=BLUE).status_code == 201
    with Session(db.engine) as session:  # make the stored copy look like an old one
        row = session.get(db.Incident, body["incident_id"])
        row.data = {k: v for k, v in row.data.items()
                    if k not in ("related_finding_ids", "patch_status", "patch_verified_at",
                                 "personal_data_affected", "updated_at")}
        session.commit()
    again = client.post("/api/v1/incidents", json=body, headers=BLUE)
    assert again.status_code == 200
