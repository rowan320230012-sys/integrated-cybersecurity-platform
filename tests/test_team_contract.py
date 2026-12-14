import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from main import app
from shared.models.asset import Asset
from shared.services.asset_registry import load_assets


def test_details_have_recovery_fields(monkeypatch):
    monkeypatch.setenv("GRC_API_KEY", "test-grc-key")
    with TestClient(app) as client:
        reply = client.get("/api/v1/assets/details", headers={"X-API-Key": "test-grc-key"})
    assert reply.status_code == 200 and len(reply.json()) == 12
    for asset in reply.json():
        assert asset["rto_minutes"] + asset["wrt_minutes"] <= asset["mtd_minutes"]
        assert "dependencies" in asset


def test_recovery_longer_than_mtd_is_rejected():
    asset = next(iter(load_assets().values())).model_dump()
    with pytest.raises(ValidationError):
        Asset.model_validate({**asset, "rto_minutes": asset["mtd_minutes"], "wrt_minutes": 1})


def test_identities_are_synthetic_and_point_to_real_assets(monkeypatch):
    monkeypatch.setenv("RED_API_KEY", "test-red-key")
    with TestClient(app) as client:
        reply = client.get("/api/v1/assets/identities", headers={"X-API-Key": "test-red-key"})
    assert reply.status_code == 200 and len(reply.json()) == 8
    known = {str(asset_id) for asset_id in load_assets()}
    for identity in reply.json():
        assert identity["synthetic"] is True and set(identity["asset_ids"]) <= known
        assert "password" not in identity
