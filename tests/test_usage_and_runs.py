"""Usage metering (E05-01) and the list of exercise runs (used by the traceability screen)."""
from shared.services import meter

RED = {"X-API-Key": "test-red"}
BLUE = {"X-API-Key": "test-blue"}
GRC = {"X-API-Key": "test-grc"}
ADMIN = {"X-API-Key": "test-admin"}
ASSET = "a1000000-0000-4000-8000-000000000002"


def test_usage_counts_calls_errors_and_cost(client, monkeypatch):
    monkeypatch.delenv("CALL_BUDGET_PER_HOUR", raising=False)
    monkeypatch.delenv("PRICE_PER_1000_CALLS", raising=False)
    meter.reset()
    for _ in range(3):
        assert client.get("/api/v1/assets/profile", headers=RED).status_code == 200
    assert client.get("/api/v1/assets/profile").status_code == 401        # no key
    assert client.get("/api/v1/findings", headers=BLUE).status_code == 200
    report = client.get("/api/v1/admin/usage", headers=ADMIN).json()
    assets = next(m for m in report["modules"] if m["module"] == "API-01 assets")
    assert assets["calls"] == 4 and assets["errors"] == 1 and assets["p95_ms"] >= 0
    assert assets["est_cost"] == round(4 * 0.5 / 1000, 4)
    assert {"role": "red_operator", "calls": 3} in report["by_role"]
    assert report["total_calls"] >= 5 and report["budget_per_hour"] is None


def test_only_admin_reads_usage(client):
    assert client.get("/api/v1/admin/usage", headers=GRC).status_code == 403
    assert client.get("/api/v1/admin/usage", headers=RED).status_code == 403
    assert client.get("/api/v1/admin/usage").status_code == 401


def test_hourly_budget_stops_a_role_but_never_the_admin(client, monkeypatch):
    monkeypatch.setenv("CALL_BUDGET_PER_HOUR", "2")
    meter.reset()
    assert client.get("/api/v1/assets/profile", headers=BLUE).status_code == 200
    assert client.get("/api/v1/assets/profile", headers=BLUE).status_code == 200
    third = client.get("/api/v1/assets/profile", headers=BLUE)
    assert third.status_code == 429 and third.json()["error"]["code"] == "BUDGET_EXCEEDED"
    assert client.get("/api/v1/assets/profile", headers=RED).status_code == 200  # own budget
    assert client.get("/api/v1/admin/usage", headers=ADMIN).json()["budget_per_hour"] == 2
    monkeypatch.delenv("CALL_BUDGET_PER_HOUR")
    assert client.get("/api/v1/assets/profile", headers=BLUE).status_code == 200


def test_runs_are_listed_newest_first(client):
    names = {f"listed-{n}" for n in range(3)}
    for name in names:
        body = {"name": name, "target_asset_ids": [ASSET]}
        assert client.post("/api/v1/exercises", json=body, headers=RED).status_code == 201
    listed = client.get("/api/v1/exercises", headers=BLUE).json()
    assert names <= {r["name"] for r in listed}
    starts = [r["started_at"] for r in listed]  # runs started in the same second may swap places
    assert starts == sorted(starts, reverse=True)
    assert client.get("/api/v1/exercises").status_code == 401
