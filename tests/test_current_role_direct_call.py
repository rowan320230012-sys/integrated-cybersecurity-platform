"""GRC screens call current_role(key) directly; that must keep working (regression)."""
import pytest
from fastapi import HTTPException

from shared.services.auth import current_role


def test_direct_call_with_key_only(monkeypatch):
    monkeypatch.setenv("GRC_API_KEY", "k-grc-test")
    assert current_role("k-grc-test") == "ciso"


def test_direct_call_wrong_key_is_401(monkeypatch):
    monkeypatch.setenv("GRC_API_KEY", "k-grc-test")
    with pytest.raises(HTTPException) as err:
        current_role("nope")
    assert err.value.status_code == 401
