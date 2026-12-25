import socket

import pytest
from fastapi.testclient import TestClient

from grc.compliance import store
from grc.compliance.web import app

_connect = socket.socket.connect


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    """Every test gets an empty database, no AI, and no network."""
    monkeypatch.setenv("COMPLIANCE_DB", str(tmp_path / "test.db"))
    for name in ("OLLAMA_MODEL", "RISK_URL", "GRC_COMPLIANCE_KEY"):  # not even from a local .env
        monkeypatch.delenv(name, raising=False)

    def local_only(sock, address):
        if isinstance(address, tuple) and address[0] not in ("127.0.0.1", "::1", "localhost"):
            raise AssertionError(f"a test tried to use the network: {address}")
        return _connect(sock, address)

    monkeypatch.setattr(socket.socket, "connect", local_only)
    store.init()


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c
