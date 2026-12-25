"""M10-02: single points of failure and STRIDE."""
from uuid import UUID

import pytest

from grc.risk.app.domain.threat_model import CONFIG, find_spofs, model_asset
from grc.risk.app.ingestion.fixtures import load_assets
from shared.models.asset import AssetType
from shared.models.finding import Stride

CISO = {"X-API-Key": "test-grc"}
ASSETS = load_assets()
TEMPLATE = next(iter(ASSETS.values()))


def graph(**needs):
    """graph(a="b") means that a depends on b."""
    ids = {name: UUID(int=place) for place, name in enumerate(needs, 1)}
    return {ids[name]: TEMPLATE.model_copy(update={
        "asset_id": ids[name], "hostname": name, "dependencies": [ids[one] for one in needed]})
        for name, needed in needs.items()}


def found(assets) -> dict:
    return {spof.hostname: spof.all_affected for spof in find_spofs(assets)}


def test_known_graphs():
    assert found(graph(a="", b="")) == {}
    assert found(graph(a="b", b="c", c="")) == {"c": ["a", "b"], "b": ["a"]}
    assert found(graph(a="c", b="c", c="")) == {"c": ["a", "b"]}


def test_loops_end():
    assert found(graph(a="b", b="a")) == {"a": ["b"], "b": ["a"]}
    assert found(graph(a="a")) == {}


def test_our_company():
    spofs = find_spofs(ASSETS)
    assert [spof.hostname for spof in spofs] == [
        "dc-01", "db-linux-01", "fw-edge-01", "payments-api-01", "app-linux-01"]
    assert len(spofs[0].all_affected) == 8 and spofs[0].highest_tier_affected == 1
    assert "support-bot-01" in spofs[0].all_affected  # only through app-linux-01
    assert "support-bot-01" not in spofs[0].needed_directly_by


def test_every_asset_type_and_all_six_categories():
    assert set(CONFIG["asset_elements"]) == {kind.value for kind in AssetType}
    assert set(CONFIG["questions"]) == {stride.value for stride in Stride}
    suggested = {threat.category for asset in ASSETS.values()
                 for threat in model_asset(asset, ASSETS).threats}
    assert suggested == set(Stride)


def test_a_database_is_a_data_store():
    [database] = [a for a in ASSETS.values() if a.asset_type is AssetType.DATABASE]
    model = model_asset(database, ASSETS)
    assert [threat.category.value for threat in model.threats] == [
        "tampering", "information_disclosure", "denial_of_service"]
    assert [flow.target for flow in model.data_flows] == ["dc-01"]


def test_api(client):
    models = client.get("/api/v1/threat-models", headers=CISO).json()
    assert len(models) == len(ASSETS)
    assert client.get("/api/v1/threat-models/spof", headers=CISO).json()[0]["hostname"] == "dc-01"


@pytest.mark.parametrize("path", ["/api/v1/threat-models", "/api/v1/threat-models/spof"])
def test_only_grc_roles(client, path):
    assert client.get(path).status_code == 401
    assert client.get(path, headers={"X-API-Key": "test-blue"}).status_code == 403
