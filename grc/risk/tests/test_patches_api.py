"""M10-04, patching: a verified retest removes what a finding added to residual risk."""
from datetime import timedelta
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from grc.risk.app.db.models import PatchCheck, utc_now
from grc.risk.app.ingestion.fixtures import load_finding, load_incident
from grc.risk.tests.test_methods import OTHERS, VALUES

CISO, HOOK = {"X-API-Key": "test-grc"}, {"X-API-Key": "test-webhook"}
FINDING = load_finding().model_dump(mode="json")
INCIDENT = load_incident().model_dump(mode="json")
# By hand. Chosen: G-5 (moderate, low) = low; I-2 (low, high) = low.
# With the finding: G-5 (moderate, very_high) = high; I-2 (high, high) = high.
NIST = {"likelihood_of_initiation_or_occurrence": "moderate",
        "likelihood_of_adverse_impact": "low", "impact": "high"}


def make_risk(client, method="nist_sp_800_30", inputs=NIST):
    risk = client.post("/api/v1/risks", headers=CISO, json={
        "asset_id": FINDING["asset_id"], "title": "Portal data leak", "description": "Synthetic",
        "stride": FINDING["stride"]}).json()["risk_id"]
    assert client.post(f"/api/v1/risks/{risk}/recalculate", headers=CISO, json={
        "method": method, "inputs": inputs, "rationale": "Synthetic"}).status_code == 201
    return risk


def send(client, kind, body):
    assert client.post(f"/webhooks/{kind}", json=body, headers=HOOK).status_code in (200, 201)


@pytest.fixture
def risk(client):
    risk = make_risk(client)
    send(client, "finding", FINDING)
    assert levels(client, risk) == ("high", "high")
    return risk


def check(client, result="verified", finding=FINDING["finding_id"], headers=CISO, **change):
    body = {"result": result, "checked_at": "2026-12-05T10:00:00Z",
            "evidence": "Query is parameterised; the PoC was run again", **change}
    return client.post(f"/api/v1/findings/{finding}/patch", json=body, headers=headers)


def levels(client, risk):
    row = client.get(f"/api/v1/risks/{risk}", headers=CISO).json()
    return row["inherent_level"], row["residual_level"]


def history(client, risk):
    return client.get(f"/api/v1/risks/{risk}/history", headers=CISO).json()


def test_verified_patch_lowers_residual_risk_only(client, risk):
    reply = check(client)
    assert reply.status_code == 201
    assert reply.json() == {"finding_id": FINDING["finding_id"], "patch_status": "verified",
                            "changes": [{"risk_id": risk, "inherent": "high",
                                         "residual_before": "high", "residual_after": "low"}]}
    assert levels(client, risk) == ("high", "low")
    patch = history(client, risk)[0]["result"]["residual"]["patch"]
    assert patch == {"rule": "verified-patch-1", "finding_ids": [FINDING["finding_id"]],
                     "open_finding_ids": []}
    log = client.get("/api/v1/audit-log", headers=CISO).json()
    assert {"finding.patch_verified", "risk.assess"} <= {row["action"] for row in log[:2]}


def test_a_failed_retest_changes_nothing_and_a_later_one_takes_the_patch_back(client, risk):
    rows = len(history(client, risk))
    assert check(client, "failed").json()["patch_status"] == "failed"
    assert levels(client, risk) == ("high", "high") and len(history(client, risk)) == rows
    check(client, checked_at="2026-12-06T10:00:00Z")
    assert levels(client, risk) == ("high", "low")
    check(client, "failed", checked_at="2026-12-07T10:00:00Z")
    assert levels(client, risk) == ("high", "high")
    # An older check that is written down late does not win over a newer one.
    assert check(client, checked_at="2026-12-05T12:00:00Z").json()["patch_status"] == "failed"
    assert levels(client, risk) == ("high", "high")


def test_repeating_a_check_adds_no_history_row(client, risk):
    check(client)
    rows = len(history(client, risk))
    check(client, checked_at="2026-12-06T10:00:00Z")
    assert len(history(client, risk)) == rows


def test_one_open_finding_keeps_residual_risk_raised(client, risk):
    second = {**FINDING, "finding_id": str(uuid4())}
    send(client, "finding", second)
    check(client)
    assert levels(client, risk) == ("high", "high")
    patch = history(client, risk)[0]["result"]["residual"]["patch"]
    assert patch["open_finding_ids"] == [second["finding_id"]]
    check(client, finding=second["finding_id"])
    assert levels(client, risk) == ("high", "low")


def test_a_new_finding_after_the_patch_raises_residual_again(client, risk):
    check(client)
    send(client, "finding", {**FINDING, "finding_id": str(uuid4()),
                             "detected_at": "2026-12-08T10:00:00Z"})
    assert levels(client, risk) == ("high", "high")


def test_containment_then_patch(client, risk):
    send(client, "incident", INCIDENT)
    # G-5 (low, very_high) = moderate; I-2 (moderate, high) = moderate.
    assert levels(client, risk) == ("high", "moderate")
    check(client)
    # G-5 (low, low) = low; I-2 (low, high) = low.
    assert levels(client, risk) == ("high", "low")
    residual = history(client, risk)[0]["result"]["residual"]
    assert residual["adjustments"] and residual["patch"]


def test_a_risk_made_after_the_patch_gets_it_too(client):
    send(client, "finding", FINDING)
    assert check(client).json()["changes"] == []
    assert levels(client, make_risk(client)) == ("high", "low")


@pytest.mark.parametrize("method", OTHERS)
def test_every_method(client, method):
    risk = make_risk(client, method, VALUES[method])
    before = levels(client, risk)
    send(client, "finding", FINDING)
    raised = levels(client, risk)
    check(client)
    assert levels(client, risk) == (raised[0], before[1])


@pytest.mark.parametrize("change", [
    {"result": "maybe"}, {"evidence": "  "}, {"evidence": "a\x00b"}, {"level": "low"},
    {"checked_at": "2026-12-05T10:00:00"}, {"checked_at": "2026-12-05T10:00:00+02:00"},
    {"checked_at": FINDING["detected_at"]},
    {"checked_at": (utc_now() + timedelta(days=1)).isoformat()}])
def test_bad_checks_are_refused(client, risk, change):
    assert check(client, **change).status_code == 422
    assert levels(client, risk) == ("high", "high")


def test_unknown_finding_and_roles(client, risk):
    assert check(client, finding=str(uuid4())).status_code == 404
    assert check(client, headers={}).status_code == 401
    for key in ("test-blue", "test-red", "test-webhook"):
        assert check(client, headers={"X-API-Key": key}).status_code in (401, 403)
    assert levels(client, risk) == ("high", "high")


def test_checks_are_kept(client, database, risk):
    check(client)
    engine = create_engine(database)
    with Session(engine) as session:
        session.query(PatchCheck).one().result = "failed"
        with pytest.raises(RuntimeError):
            session.flush()
        session.rollback()
        with pytest.raises(IntegrityError):
            session.execute(text("UPDATE patch_checks SET result = 'maybe'"))
    engine.dispose()


def test_on_the_screen(client, risk):
    client.post("/ui/login", data={"key": "test-grc"})
    page = f"/ui/risks/{risk}"
    assert "Not checked" in client.get(page).text
    form = {"finding_id": FINDING["finding_id"], "result": "verified",
            "checked_at": "2026-12-05T10:00", "evidence": "<b>Retested</b>"}
    bad = client.post(f"{page}/patch", data={**form, "checked_at": ""})
    assert bad.status_code == 422 and 'role="alert"' in bad.text
    shown = client.post(f"{page}/patch", data=form)
    assert shown.status_code == 200 and "Before patch" in shown.text
    assert "1 finding(s) patched and retested" in shown.text
    assert "&lt;b&gt;Retested" in shown.text and "<b>Retested" not in shown.text
    assert "still there until it is patched" not in shown.text
    assert "<td>Verified</td>" in client.get("/ui/findings").text
    assert "Verified patch, all methods" in client.get("/ui/methods").text
