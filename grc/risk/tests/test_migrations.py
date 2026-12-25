import logging

from alembic import command
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect

from grc.risk.app.ingestion.fixtures import load_finding
from grc.risk.app.main import create_app


def tables(url):
    engine = create_engine(url)
    names = set(inspect(engine).get_table_names())
    engine.dispose()
    return names


def test_upgrade_and_downgrade(database, alembic_config):
    command.upgrade(alembic_config, "head")
    assert tables(database) == {"alembic_version", "risks", "audit_log",
                                "risk_assessments", "findings", "risk_findings",
                                "incidents", "risk_incidents", "bia_assessments",
                                "treatments", "approvals", "patch_checks", "safeguards", "optimizations",
                                "business_services", "recovery_plans", "site_reviews", "vendors",
                                "vendor_slas", "sla_measurements", "breach_cases",
                                "breach_events", "csirt_assignments", "after_action_reviews",
                                "compliance_exports", "risk_controls"}
    command.downgrade(alembic_config, "base")
    assert tables(database) == {"alembic_version"}


def test_migrations_match_the_models(alembic_config):
    command.upgrade(alembic_config, "head")
    command.check(alembic_config)  # raises if a model change has no migration


def test_health_reports_a_database_without_migrations(database):
    with TestClient(create_app(database)) as client:
        reply = client.get("/health")
    assert reply.status_code == 503
    assert reply.json()["error"]["code"] == "DATABASE_NOT_READY"


def test_an_old_database_is_reported_and_not_a_500(database, alembic_config, caplog):
    command.upgrade(alembic_config, "0006")
    logging.getLogger("uvicorn.error").disabled = False  # Alembic's logging setup may switch it off
    finding, admin = load_finding().model_dump(mode="json"), {"X-API-Key": "test-admin"}
    with TestClient(create_app(database), raise_server_exceptions=False) as client:
        assert "needs 0010" in caplog.text
        risk = client.post("/api/v1/risks", headers=admin, json={
            "asset_id": finding["asset_id"], "title": "Old", "description": "Synthetic",
            "stride": finding["stride"]}).json()["risk_id"]
        assert client.post(f"/api/v1/risks/{risk}/recalculate", headers=admin, json={
            "method": "nist_sp_800_30", "rationale": "Synthetic", "inputs": {
                "likelihood_of_initiation_or_occurrence": "moderate",
                "likelihood_of_adverse_impact": "low", "impact": "high"}}).status_code == 201
        for reply in (client.get("/health"),
                      client.post("/webhooks/finding", json=finding, headers=admin)):
            assert reply.status_code == 503
            assert reply.json()["error"]["code"] == "DATABASE_NOT_READY"
            assert "upgrade head" in reply.json()["error"]["message"]
        command.upgrade(alembic_config, "head")  # nothing was half saved, so it can be sent again
        assert client.get("/health").status_code == 200
        assert client.post("/webhooks/finding", json=finding, headers=admin).status_code == 201
        now = client.get(f"/api/v1/risks/{risk}", headers=admin).json()
        assert now["inherent_level"] == "high"  # the old risk was kept and works


def test_other_database_errors_stay_a_500(client):
    from sqlalchemy import text
    app = client.app

    @app.get("/broken")
    def broken():
        with app.state.engine.connect() as connection:
            connection.execute(text("SELECT * FROM no_such_table"))

    with TestClient(app, raise_server_exceptions=False) as quiet:
        assert quiet.get("/broken").status_code == 500
