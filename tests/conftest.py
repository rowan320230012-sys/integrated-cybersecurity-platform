"""Test keys and a throwaway database, so tests never touch your real .env or m01.db."""
import os
import tempfile

import pytest

for role in ("RED", "BLUE", "GRC", "ADMIN"):
    os.environ[f"{role}_API_KEY"] = f"test-{role.lower()}"
os.environ["DATABASE_URL"] = f"sqlite:///{tempfile.mkdtemp()}/test.db"

from fastapi.testclient import TestClient  # noqa: E402

from main import app  # noqa: E402


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c
