"""M11-01: four strategies. M11-03: nothing leaves PENDING_CISO_APPROVAL without the CISO."""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from grc.risk.app.db.models import Approval, utc_now
from grc.risk.app.domain.seal import make_seal, seal_matches
from grc.risk.app.ingestion.fixtures import load_finding
from grc.risk.app.services import approvals

CISO = {"X-API-Key": "test-grc"}
ADMIN = {"X-API-Key": "test-admin"}
FINDING = load_finding().model_dump(mode="json")
PENDING = "PENDING_CISO_APPROVAL"
SOON = (utc_now().date() + timedelta(days=90)).isoformat()
PAST = (utc_now().date() - timedelta(days=2)).isoformat()
PLANS = {
    "mitigate": {"safeguard": "Parameterised queries", "responsible": "Dev lead (synthetic)",
                 "due_date": SOON, "cost": 5000},
    "transfer": {"transfer_type": "cyber_insurance", "third_party": "Insurer (synthetic)",
                 "coverage": "Breach costs only", "valid_until": SOON, "cost": 900},
    "avoid": {"activity_to_stop": "Public product search", "business_effect": "Fewer visitors",
              "responsible": "Product owner (synthetic)", "due_date": SOON},
    "accept": {"reason": "Low value data", "valid_until": SOON}}
EXCEPTION = {"asset_id": FINDING["asset_id"], "policy": "Passwords change every 90 days",
             "reason": "Vendor system", "compensating_controls": "MFA", "valid_until": SOON}
SIGN = {"decision": "APPROVED", "approver_name": "CISO (synthetic)", "rationale": "Within appetite"}


@pytest.fixture
def risk(client):
    risk_id = client.post("/api/v1/risks", headers=CISO, json={
        "asset_id": FINDING["asset_id"], "title": "Portal data leak", "description": "Synthetic",
        "stride": FINDING["stride"]}).json()["risk_id"]
    client.post(f"/api/v1/risks/{risk_id}/recalculate", headers=CISO, json={
        "method": "nist_sp_800_30", "rationale": "Synthetic", "inputs": {
            "likelihood_of_initiation_or_occurrence": "moderate",
            "likelihood_of_adverse_impact": "low", "impact": "high"}})
    return risk_id


def treat(client, risk_id, strategy, headers=ADMIN, **change):
    return client.post(f"/api/v1/risks/{risk_id}/treatments", headers=headers,
                       json={"strategy": strategy, **PLANS[strategy], **change})


@pytest.fixture
def pending(client, risk):
    return treat(client, risk, "accept").json()["approval_id"]


def sign(client, approval_id, headers=CISO, **change):
    return client.post(f"/api/v1/approvals/{approval_id}/decision", json={**SIGN, **change},
                       headers=headers)


def approval(client, approval_id):
    return client.get(f"/api/v1/approvals/{approval_id}", headers=CISO).json()


def run_sql(client, statement, **values):
    with client.app.state.engine.begin() as connection:
        connection.execute(text(statement), values)


# --- M11-01 ---

@pytest.mark.parametrize("strategy", ["mitigate", "transfer", "avoid"])
def test_treatment_workflow(client, risk, strategy):
    row = treat(client, risk, strategy)
    assert row.status_code == 201 and row.json()["state"] == "PLANNED"
    assert row.json()["plan"] == PLANS[strategy]
    url = f"/api/v1/treatments/{row.json()['treatment_id']}/status"
    codes = [client.post(url, json={"status": s}, headers=ADMIN).status_code
             for s in ("COMPLETED", "IN_PROGRESS", "COMPLETED", "CANCELLED")]
    assert codes == [409, 200, 200, 409]  # no skipping, and the end is the end
    [listed] = client.get(f"/api/v1/risks/{risk}/treatments", headers=CISO).json()
    assert listed["state"] == "COMPLETED"


@pytest.mark.parametrize("strategy", PLANS)
def test_every_field_of_a_strategy_is_required(client, risk, strategy):
    for name in PLANS[strategy]:
        body = {"strategy": strategy, **PLANS[strategy]}
        del body[name]
        assert client.post(f"/api/v1/risks/{risk}/treatments", json=body,
                           headers=CISO).status_code == 422
    assert treat(client, risk, strategy, extra=1).status_code == 422
    assert client.get(f"/api/v1/risks/{risk}/treatments", headers=CISO).json() == []


@pytest.mark.parametrize("change", [{"cost": -1}, {"cost": 1.5}, {"cost": "5"}, {"safeguard": " "},
                                    {"due_date": PAST}, {"due_date": "soon"}])
def test_bad_treatment_is_refused(client, risk, change):
    assert treat(client, risk, "mitigate", **change).status_code == 422


def test_unknown_strategy_is_refused(client, risk):
    assert client.post(f"/api/v1/risks/{risk}/treatments", headers=CISO, json={
        **PLANS["accept"], "strategy": "ignore"}).status_code == 422


# --- M11-03 ---

def test_acceptance_waits_for_the_ciso(client, risk):
    row = treat(client, risk, "accept").json()
    assert row["state"] == PENDING
    for status in ("IN_PROGRESS", "COMPLETED", "CANCELLED"):
        assert client.post(f"/api/v1/treatments/{row['treatment_id']}/status",
                           json={"status": status}, headers=CISO).status_code == 409
    waiting = approval(client, row["approval_id"])
    assert (waiting["status"], waiting["in_force"], waiting["seal"]) == (PENDING, False, None)
    assert treat(client, risk, "accept").status_code == 409  # one open request at a time


@pytest.mark.parametrize("decision", ["APPROVED", "REJECTED"])
def test_ciso_signs(client, risk, pending, decision):
    reply = sign(client, pending, decision=decision)
    assert reply.status_code == 200
    row = reply.json()
    assert (row["status"], row["seal_status"]) == (decision, "valid")
    assert row["in_force"] is (decision == "APPROVED")
    assert row["levels"] == {"method": "nist_sp_800_30", "inherent": "low", "residual": "low"}
    [treatment] = client.get(f"/api/v1/risks/{risk}/treatments", headers=CISO).json()
    assert treatment["state"] == decision
    assert sign(client, pending, decision="REJECTED").status_code == 409  # decided once
    actions = [r["action"] for r in client.get("/api/v1/audit-log", headers=CISO).json()]
    assert actions[:3] == [f"approval.{decision.lower()}", "approval.request", "treatment.create"]


@pytest.mark.parametrize("change", [{"rationale": ""}, {"rationale": "   "}, {"rationale": None},
                                    {"approver_name": " "}, {"decision": "PENDING"},
                                    {"decided_role": "ciso"}])
def test_incomplete_signature_is_refused(client, pending, change):
    assert sign(client, pending, **change).status_code == 422
    assert approval(client, pending)["status"] == PENDING


@pytest.mark.parametrize("key, status", [(None, 401), ("test-webhook", 401), ("test-red", 403),
                                         ("test-blue", 403), ("test-admin", 403)])
def test_only_the_ciso_can_sign(client, pending, key, status):
    assert sign(client, pending, headers={"X-API-Key": key} if key else {}).status_code == status
    assert approval(client, pending)["status"] == PENDING


def test_nothing_is_signed_without_a_key(client, pending, monkeypatch):
    for key in ("", "too-short"):
        monkeypatch.setenv("GRC_SIGNING_KEY", key)
        assert sign(client, pending).status_code == 503
        assert approval(client, pending)["status"] == PENDING


def test_policy_exception_has_the_same_lock(client):
    row = client.post("/api/v1/policy-exceptions", json=EXCEPTION, headers=ADMIN)
    assert row.status_code == 201 and row.json()["status"] == PENDING
    assert sign(client, row.json()["approval_id"], headers=ADMIN).status_code == 403
    assert sign(client, row.json()["approval_id"]).json()["in_force"] is True
    for change in ({"policy": ""}, {"valid_until": PAST}, {"asset_id": str(uuid4())}):
        assert client.post("/api/v1/policy-exceptions", json={**EXCEPTION, **change},
                           headers=ADMIN).status_code == 422


def test_risk_must_be_assessed_before_acceptance(client):
    risk_id = client.post("/api/v1/risks", headers=CISO, json={
        "asset_id": FINDING["asset_id"], "title": "New", "description": "Synthetic"}
        ).json()["risk_id"]
    assert treat(client, risk_id, "accept").status_code == 409


def test_two_decisions_at_once(client, pending):
    with ThreadPoolExecutor(4) as pool:
        codes = list(pool.map(lambda d: sign(client, pending, decision=d).status_code,
                              ["APPROVED", "REJECTED"] * 2))
    assert sorted(codes) == [200, 409, 409, 409]
    assert approval(client, pending)["seal_status"] == "valid"


def test_expired_acceptance(client, pending, monkeypatch):
    now = utc_now()
    monkeypatch.setattr(approvals, "utc_now", lambda: now + timedelta(days=91))
    assert sign(client, pending).status_code == 422  # too late to approve
    monkeypatch.setattr(approvals, "utc_now", lambda: now)
    assert sign(client, pending).json()["in_force"] is True
    monkeypatch.setattr(approvals, "utc_now", lambda: now + timedelta(days=90))
    assert approval(client, pending)["in_force"] is True  # the last day still counts
    monkeypatch.setattr(approvals, "utc_now", lambda: now + timedelta(days=91))
    assert approval(client, pending)["in_force"] is False


def test_a_changed_risk_level_is_shown(client, pending):
    assert sign(client, pending).json()["level_changed"] is False
    client.post("/webhooks/finding", json=FINDING, headers=ADMIN)
    row = approval(client, pending)
    assert row["level_changed"] is True and row["levels"]["inherent"] == "low"


def test_decisions_signed_before_the_other_methods_stay_valid():
    now = {"method": "nist_sp_800_30", "inherent": "low", "residual": "low"}
    assert not approvals._changed({"inherent": "low", "residual": "low"}, now)
    assert approvals._changed({"inherent": "low", "residual": "very_low"}, now)
    assert approvals._changed({**now, "method": "ebios_rm"}, now)  # same word, other scale
    assert not approvals._changed(None, now)


# --- the seal ---

@pytest.mark.parametrize("change", [
    "rationale = 'Something else'", "approver_name = 'Someone else'", "status = 'REJECTED'",
    "decided_at = '2026-01-01 00:00:00+00:00'", "requested_role = 'ciso'",
    "request = '{\"reason\": \"x\", \"valid_until\": \"2099-01-01\", \"risk_id\": \"x\"}'",
    "levels = '{\"inherent\": \"very_low\", \"residual\": \"very_low\"}'"])
def test_a_change_in_the_database_breaks_the_seal(client, pending, change):
    assert sign(client, pending).json()["seal_status"] == "valid"
    run_sql(client, f"UPDATE approvals SET {change}")
    row = approval(client, pending)
    assert row["seal_status"] == "broken" and row["in_force"] is False
    client.post("/ui/login", data={"key": "test-grc"})
    assert "The seal does not match" in client.get(f"/ui/approvals/{pending}").text


def test_moving_an_acceptance_to_another_risk_breaks_the_seal(client, pending):
    sign(client, pending)
    client.post("/api/v1/risks", headers=CISO, json={
        "asset_id": FINDING["asset_id"], "title": "Other", "description": "Synthetic"})
    run_sql(client, "UPDATE treatments SET risk_id = "
                    "(SELECT risk_id FROM risks WHERE title = 'Other')")
    assert approval(client, pending)["seal_status"] == "broken"


def test_another_signing_key_does_not_match(client, pending, monkeypatch):
    sign(client, pending)
    monkeypatch.setenv("GRC_SIGNING_KEY", "x" * 40)
    assert approval(client, pending)["seal_status"] == "broken"
    monkeypatch.delenv("GRC_SIGNING_KEY")
    row = approval(client, pending)
    assert row["seal_status"] == "cannot_check" and row["in_force"] is False


def test_the_database_enforces_the_lock_too(client, pending):
    seal = "0" * 64
    for change in ("status = 'APPROVED'",
                   f"status = 'APPROVED', approver_name = 'x', decided_role = 'ciso', "
                   f"decided_at = '2026-01-01 00:00:00', seal = '{seal}'",  # no rationale
                   f"status = 'APPROVED', approver_name = 'x', decided_role = 'admin', "
                   f"rationale = 'x', decided_at = '2026-01-01 00:00:00', seal = '{seal}'",
                   "status = 'DONE'", "treatment_id = NULL"):
        with pytest.raises(IntegrityError):
            run_sql(client, f"UPDATE approvals SET {change}")
    with pytest.raises(IntegrityError):
        run_sql(client, "UPDATE treatments SET status = 'COMPLETED'")
    with Session(client.app.state.engine) as session, pytest.raises(RuntimeError):
        session.query(Approval).one().rationale = "changed"
        session.commit()


def test_seal_depends_on_every_character():
    seal = make_seal({"a": "x", "b": None}, "k" * 32)
    assert seal_matches({"b": None, "a": "x"}, "k" * 32, seal)  # order of names is irrelevant
    assert not seal_matches({"a": "x ", "b": None}, "k" * 32, seal)
    assert not seal_matches({"a": "x", "b": None}, "K" * 32, seal)


# --- screens ---

def test_story_on_the_screen(client, risk):
    client.post("/ui/login", data={"key": "test-admin"})
    page = client.post(f"/ui/risks/{risk}/treat/accept", data=PLANS["accept"])
    url = page.url.path
    assert url.startswith("/ui/approvals/") and PENDING in page.text
    assert "Sign decision" not in page.text  # an admin has no form
    assert client.post(url, data=SIGN).status_code == 403
    client.post("/ui/login", data={"key": "test-grc"})
    assert "Sign decision" in client.get(url).text
    refused = client.post(url, data={**SIGN, "rationale": " "})
    assert refused.status_code == 422 and PENDING in refused.text
    signed = client.post(url, data=SIGN).text
    assert "in force" in signed and "Seal: <strong>Valid</strong>" in signed
    assert "Accept: APPROVED</strong> (in force)" in client.get(f"/ui/risks/{risk}").text
    run_sql(client, "UPDATE approvals SET rationale = 'changed'")
    assert "Accept: APPROVED</strong> (not in force)" in client.get(f"/ui/risks/{risk}").text


def test_treatment_forms(client, risk):
    client.post("/ui/login", data={"key": "test-grc"})
    for strategy in ("mitigate", "transfer", "avoid"):
        url = f"/ui/risks/{risk}/treat/{strategy}"
        for name in PLANS[strategy]:
            assert f'name="{name}"' in client.get(url).text
        assert client.post(url, data={}).status_code == 422
        assert client.post(url, data=PLANS[strategy]).url.path == f"/ui/risks/{risk}"
    row = client.get(f"/api/v1/risks/{risk}/treatments", headers=CISO).json()[0]
    page = client.post(f"/ui/treatments/{row['treatment_id']}/status",
                       data={"risk_id": risk, "status": "IN_PROGRESS"})
    assert "IN_PROGRESS" in page.text
    assert client.get(f"/ui/risks/{risk}/treat/ignore").status_code == 404
    page = client.post("/ui/exceptions/new", data=EXCEPTION)
    assert PENDING in page.text and EXCEPTION["policy"] in client.get("/ui/approvals").text
