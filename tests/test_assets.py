import time

import pytest
REQUIRED = {"asset_id", "hostname", "ip_or_url", "criticality_tier",
            "mtd_minutes", "rpo_minutes", "applicable_standards"}


@pytest.fixture(autouse=True)
def signed_in(client):
    global api
    api = client
    api.headers["X-API-Key"] = "test-blue"


def test_profile_returns_exactly_the_srs_fields():
    rows = api.get("/api/v1/assets/profile").json()
    assert len(rows) == 12
    assert all(set(r) == REQUIRED for r in rows)


def test_filter_by_tier():
    rows = api.get("/api/v1/assets/profile?max_tier=2").json()
    assert rows and all(r["criticality_tier"] <= 2 for r in rows)


def test_get_one_asset():
    first = api.get("/api/v1/assets/profile").json()[0]
    assert api.get(f"/api/v1/assets/{first['asset_id']}").json() == first


def test_errors():
    assert api.get("/api/v1/assets/00000000-0000-4000-8000-000000000000").status_code == 404
    assert api.get("/api/v1/assets/not-a-uuid").status_code == 422
    assert api.get("/api/v1/assets/profile?max_tier=9").status_code == 422


def test_p95_latency_under_500_ms():
    times = []
    for _ in range(100):
        start = time.perf_counter()
        api.get("/api/v1/assets/profile")
        times.append(time.perf_counter() - start)
    assert sorted(times)[94] < 0.5
