import json
from uuid import uuid4

import pytest
from sqlalchemy.orm import Session

from grc.risk.app.config import RISK_ROOT
from grc.risk.app.db.models import AuditLog
from grc.risk.app.main import create_app

CISO = {"X-API-Key": "test-grc"}
ADMIN = {"X-API-Key": "test-admin"}
WEB_PORTAL = "a1000000-0000-4000-8000-000000000002"
BODY = {"asset_id": WEB_PORTAL, "title": "Portal data leak",
        "description": "Synthetic example. بيانات تجريبية"}


def test_health(client):
    reply = client.get("/health").json()
    assert reply["status"] == "ok" and reply["revision"] == "0006"


def test_assets_come_from_the_shared_registry(client):
    assets = client.get("/api/v1/assets", headers=CISO).json()
    assert len(assets) == 12 and assets[1]["hostname"] == "web-portal-01"
    assert client.get("/api/v1/assets").status_code == 401


def test_saved_api_description_is_current():
    saved = json.loads((RISK_ROOT / "docs" / "openapi.json").read_text(encoding="utf-8"))
    assert saved == create_app("sqlite://").openapi(), "run scripts/export_openapi.py"


def test_create_then_read(client):
    created = client.post("/api/v1/risks", json=BODY, headers=CISO)
    assert created.status_code == 201
    risk = created.json()
    assert risk["description"] == BODY["description"]
    assert risk["risk_owner"] == "Head of Digital Banking (synthetic)"  # from the registry
    assert risk["created_at"].endswith("Z")
    assert client.get(f"/api/v1/risks/{risk['risk_id']}", headers=ADMIN).json() == risk


def test_list_filters_and_pages(client):
    other = {**BODY, "asset_id": "a1000000-0000-4000-8000-000000000003"}
    for body in (BODY, BODY, other):
        client.post("/api/v1/risks", json=body, headers=CISO)
    assert len(client.get("/api/v1/risks", headers=CISO).json()) == 3
    assert len(client.get(f"/api/v1/risks?asset_id={WEB_PORTAL}", headers=CISO).json()) == 2
    assert len(client.get("/api/v1/risks?limit=1&offset=2", headers=CISO).json()) == 1


@pytest.mark.parametrize("change", [
    {"title": "   "}, {"title": "x" * 201}, {"title": "a\x00b"}, {"asset_id": "not-a-uuid"},
    {"asset_id": str(uuid4())}, {"score": 5}, {"description": None},
])
def test_invalid_input_is_refused_and_not_stored(client, change):
    reply = client.post("/api/v1/risks", json={**BODY, **change}, headers=CISO)
    assert reply.status_code == 422 and "request_id" in reply.json()
    assert client.get("/api/v1/risks", headers=CISO).json() == []
    assert client.get("/api/v1/audit-log", headers=CISO).json() == []


def test_unknown_risk(client):
    assert client.get(f"/api/v1/risks/{uuid4()}", headers=CISO).status_code == 404


@pytest.mark.parametrize("key, status", [(None, 401), ("wrong", 401), ("test-red", 403),
                                         ("test-blue", 403)])
def test_only_ciso_and_admin(client, key, status):
    headers = {"X-API-Key": key} if key else {}
    assert client.post("/api/v1/risks", json=BODY, headers=headers).status_code == status
    assert client.get("/api/v1/risks", headers=headers).status_code == status
    assert client.get("/api/v1/audit-log", headers=headers).status_code == status


def test_create_is_audited(client):
    reply = client.post("/api/v1/risks", json=BODY, headers=CISO)
    [row] = client.get("/api/v1/audit-log", headers=CISO).json()
    assert (row["role"], row["action"]) == ("ciso", "risk.create")
    assert row["entity_id"] == reply.json()["risk_id"]
    assert row["request_id"] == reply.headers["X-Request-ID"]


@pytest.mark.parametrize("attack", ["change", "delete"])
def test_audit_rows_cannot_be_changed(client, attack):
    client.post("/api/v1/risks", json=BODY, headers=CISO)
    with Session(client.app.state.engine) as session:
        row = session.query(AuditLog).one()
        if attack == "change":
            row.role = "someone else"
        else:
            session.delete(row)
        with pytest.raises(RuntimeError):
            session.commit()
