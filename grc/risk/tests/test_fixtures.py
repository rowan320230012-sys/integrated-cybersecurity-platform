"""The shared sample files load, validate and refer to known assets."""
from grc.risk.app.ingestion import fixtures


def test_registry_has_the_twelve_assets():
    assets = fixtures.load_assets()
    assert len(assets) == 12
    assert all(dep in assets for asset in assets.values() for dep in asset.dependencies)


def test_findings_point_to_known_assets():
    assets = fixtures.load_assets()
    findings = [fixtures.load_finding(), *fixtures.load_sarif_findings()]
    assert len(findings) == 2
    assert all(finding.asset_id in assets for finding in findings)


def test_incident_points_to_a_known_asset():
    assert fixtures.load_incident().asset_id in fixtures.load_assets()
