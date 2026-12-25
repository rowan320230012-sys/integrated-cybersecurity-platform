"""M12-01: RTO + WRT <= MTD is a hard rule, and RPO is never part of it."""
import pytest
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from grc.risk.app.db.models import BiaAssessment
from grc.risk.app.domain.bia import RecoveryTimes, check
from grc.risk.app.ingestion.fixtures import load_assets

CISO = {"X-API-Key": "test-grc"}
PORTAL = "a1000000-0000-4000-8000-000000000002"  # registry: MTD 60, RTO 30, WRT 15, RPO 15
BODY = {"asset_id": PORTAL, "mtd_minutes": 60, "rto_minutes": 40, "wrt_minutes": 20,
        "rpo_minutes": 15, "rationale": "Synthetic"}


def times(mtd, rto, wrt, rpo=0):
    return RecoveryTimes(mtd_minutes=mtd, rto_minutes=rto, wrt_minutes=wrt, rpo_minutes=rpo)


def post(client, headers=CISO, **change):
    return client.post("/api/v1/bia/assess", json={**BODY, **change}, headers=headers)


def saved(client):
    return client.get(f"/api/v1/bia/{PORTAL}/history", headers=CISO).json()


def portal(client):
    rows = client.get("/api/v1/bia", headers=CISO).json()
    assert len(rows) == 12
    return next(row for row in rows if row["asset_id"] == PORTAL)


@pytest.mark.parametrize("mtd, rto, wrt, margin, valid", [
    (60, 40, 19, 1, True), (60, 40, 20, 0, True), (60, 40, 21, -1, False),
    (60, 60, 0, 0, True), (60, 61, 0, -1, False), (1, 1, 0, 0, True)])
def test_the_rule(mtd, rto, wrt, margin, valid):
    result = check(times(mtd, rto, wrt))
    assert (result.margin_minutes, result.valid) == (margin, valid)


def test_rpo_never_changes_the_result():
    assert len({check(times(60, 40, 20, rpo)).model_dump_json() for rpo in (0, 1, 60, 99999)}) == 1


def test_every_registry_asset_passes():
    for asset in load_assets().values():
        assert check(times(asset.mtd_minutes, asset.rto_minutes, asset.wrt_minutes)).valid


@pytest.mark.parametrize("bad", [
    {"mtd_minutes": 0}, {"mtd_minutes": -60}, {"rto_minutes": 0}, {"rto_minutes": -1},
    {"wrt_minutes": -1}, {"rpo_minutes": -1}, {"rto_minutes": 1.5}, {"rto_minutes": "40"},
    {"rto_minutes": True}, {"rto_minutes": None}, {"mtd_minutes": 10**12}])
def test_invalid_input_is_refused(bad):
    good = {name: BODY[name] for name in RecoveryTimes.model_fields}
    RecoveryTimes(**good)
    with pytest.raises(ValidationError):
        RecoveryTimes(**{**good, **bad})
    with pytest.raises(ValidationError):  # and nothing may be missing
        RecoveryTimes(**{name: value for name, value in good.items() if name not in bad})


def test_valid_times_are_saved(client):
    assert portal(client)["source"] == "registry"
    reply = post(client)
    assert reply.status_code == 201
    assert reply.json()["timeline"] == {"recovery_minutes": 60, "margin_minutes": 0, "valid": True}
    post(client, wrt_minutes=10)
    assert [row["wrt_minutes"] for row in saved(client)] == [10, 20]  # newest first
    now = portal(client)
    assert now["source"] == "assessment" and now["timeline"]["margin_minutes"] == 10


def test_one_minute_over_is_refused_and_audited(client):
    reply = post(client, wrt_minutes=21)
    assert reply.status_code == 422
    error = reply.json()["error"]
    assert error["code"] == "RECOVERY_EXCEEDS_MTD" and "= 61 minutes" in error["message"]
    assert saved(client) == [] and portal(client)["source"] == "registry"
    [row] = client.get("/api/v1/audit-log", headers=CISO).json()
    assert (row["action"], row["entity_id"]) == ("bia.refuse", PORTAL)


@pytest.mark.parametrize("change", [
    {"rto_minutes": -5}, {"rto_minutes": "40"}, {"rationale": " "}, {"extra": 1},
    {"asset_id": "a1000000-0000-4000-8000-0000000000ff"}])
def test_bad_request_saves_nothing(client, change):
    assert post(client, **change).status_code == 422
    assert saved(client) == []


def test_the_database_enforces_the_rule_too(client):
    """Even code that skips the service cannot store times that break the rule."""
    bad = {**BODY, "asset_id": next(iter(load_assets())), "role": "ciso"}
    for change in ({"wrt_minutes": 21}, {"rpo_minutes": -1}, {"rto_minutes": 0}):
        with Session(client.app.state.engine) as session, pytest.raises(IntegrityError):
            session.add(BiaAssessment(**{**bad, **change}))
            session.commit()
    post(client)
    with Session(client.app.state.engine) as session, pytest.raises(IntegrityError):
        session.execute(text("UPDATE bia_assessments SET rto_minutes = 41"))


@pytest.mark.parametrize("key, status", [(None, 401), ("test-red", 403), ("test-blue", 403),
                                         ("test-webhook", 401), ("test-admin", 201)])
def test_who_may_assess(client, key, status):
    assert post(client, headers={"X-API-Key": key} if key else {}).status_code == status


def test_screen(client):
    client.post("/ui/login", data={"key": "test-grc"})
    form = {name: str(value) for name, value in BODY.items() if name != "asset_id"}
    url = f"/ui/bia/{PORTAL}"
    page = client.post(url, data={**form, "wrt_minutes": "21"})
    assert page.status_code == 422 and "= 61 minutes" in page.text
    assert 'value="21"' in page.text  # what was typed is kept
    for wrong in ("abc", "", "1.5", "-1"):
        assert client.post(url, data={**form, "rto_minutes": wrong}).status_code == 422
    assert saved(client) == []
    assert "40 + 20 = 60" in client.post(url, data=form).text
    assert "<strong>60</strong>" in client.get("/ui/bia").text
