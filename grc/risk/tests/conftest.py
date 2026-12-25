"""Test keys and throwaway databases. Every database test runs on SQLite and PostgreSQL."""
import os
from uuid import uuid4

for _role in ("RED", "BLUE", "GRC", "ADMIN"):
    os.environ[f"{_role}_API_KEY"] = f"test-{_role.lower()}"
os.environ["GRC_WEBHOOK_KEY"] = "test-webhook"
os.environ["GRC_COMPLIANCE_KEY"] = "test-compliance"
os.environ["GRC_SIGNING_KEY"] = "test-signing-key-" + "0" * 32
os.environ["GRC_FRONTEND_DIR"] = "not-built"  # the same result with and without a build
os.environ["GRC_DATABASE_URL"] = "sqlite://"  # the module-level app must not touch real data

import pytest  # noqa: E402
from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine, text  # noqa: E402
from sqlalchemy.engine import make_url  # noqa: E402

from grc.risk.app.config import RISK_ROOT  # noqa: E402
from grc.risk.app.main import create_app  # noqa: E402


def pytest_configure(config):
    # PuLP is pinned to version 3 on purpose; it announces version 4 at every call.
    config.addinivalue_line("filterwarnings", "ignore::DeprecationWarning:pulp")
    config.addinivalue_line("filterwarnings", "ignore:.*PuLP 4:DeprecationWarning")


@pytest.fixture(scope="session")
def postgres_server(tmp_path_factory):
    import pixeltable_pgserver as pgserver
    server = pgserver.get_server(tmp_path_factory.mktemp("pg"), cleanup_mode="delete")
    yield make_url(server.get_uri()).set(drivername="postgresql+psycopg")
    server.cleanup()


@pytest.fixture(params=["sqlite", "postgresql"])
def database(request, tmp_path):
    """The address of an empty database."""
    if request.param == "sqlite":
        yield f"sqlite:///{(tmp_path / 'test.db').as_posix()}"
        return
    server = request.getfixturevalue("postgres_server")
    name = f"t_{uuid4().hex}"
    admin = create_engine(server, isolation_level="AUTOCOMMIT")
    with admin.connect() as connection:
        connection.execute(text(f"CREATE DATABASE {name}"))
    yield server.set(database=name).render_as_string(hide_password=False)
    with admin.connect() as connection:
        connection.execute(text(f"DROP DATABASE {name} WITH (FORCE)"))
    admin.dispose()


@pytest.fixture
def alembic_config(database):
    config = Config(RISK_ROOT / "alembic.ini")
    config.attributes["url"] = database
    return config


@pytest.fixture
def client(database, alembic_config):
    command.upgrade(alembic_config, "head")
    with TestClient(create_app(database)) as test_client:
        yield test_client
