from alembic import command
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect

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
                                "treatments", "approvals", "patch_checks"}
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
