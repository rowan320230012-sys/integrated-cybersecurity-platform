"""The story of one risk: every recorded change, in order, and nothing invented."""
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text

from grc.risk.app.ingestion.fixtures import load_finding, load_incident
from grc.risk.scripts.demo_data import Demo, day, nist
from grc.risk.tests.test_compliance_link import upload
from grc.risk.tests.test_treatments import SIGN

CISO, HOOK = {"X-API-Key": "test-grc"}, {"X-API-Key": "test-webhook"}
FINDING = load_finding().model_dump(mode="json")
INCIDENT = load_incident().model_dump(mode="json")
RISK = {"asset_id": FINDING["asset_id"], "title": "Portal data leak", "description": "Synthetic",
        "stride": FINDING["stride"]}


def send(client, path, body=None, headers=CISO, method="POST"):
    prefix = "" if path.startswith("/webhooks") else "/api/v1"
    reply = client.request(method, prefix + path, json=body, headers=headers)
    assert reply.status_code in (200, 201), reply.text
    return reply.json()


def new_risk(client, **changes) -> str:
    return send(client, "/risks", {**RISK, **changes})["risk_id"]


def story(client, risk_id) -> list[dict]:
    events = send(client, f"/risks/{risk_id}/timeline", method="GET")["events"]
    assert [e["at"] for e in events] == sorted(e["at"] for e in events)
    return events


def kinds(events) -> list[str]:
    return [e["kind"] for e in events]


def steps(events, name) -> list[tuple]:
    return [(e[name]["before"], e[name]["after"]) for e in events if e[name]]


def test_the_whole_story_in_order(client):
    risk = new_risk(client)
    assert kinds(story(client, risk)) == ["risk"]
    send(client, f"/risks/{risk}/recalculate", nist("moderate", "low", "high"))
    send(client, "/webhooks/finding", FINDING, HOOK)
    send(client, "/webhooks/incident", INCIDENT, HOOK)
    plan = send(client, f"/risks/{risk}/treatments", {
        "strategy": "mitigate", "safeguard": "Parameterised queries", "cost": 5,
        "responsible": "Dev lead (synthetic)", "due_date": day(30)})["treatment_id"]
    for status in ("IN_PROGRESS", "COMPLETED"):
        send(client, f"/treatments/{plan}/status", {"status": status})
    send(client, f"/findings/{FINDING['finding_id']}/patch", {
        "result": "verified", "checked_at": "2026-12-20T10:00:00Z", "evidence": "Retest passed"})
    send(client, "/webhooks/incident", {**INCIDENT, "resolved_at": "2026-12-01T12:00:00Z"}, HOOK)
    review = send(client, f"/incidents/{INCIDENT['incident_id']}/aar", {})["aar_id"]
    send(client, f"/aars/{review}/sign", {"signer_name": "CISO (synthetic)", "rationale": "Read"})

    events = story(client, risk)
    assert kinds(events) == ["risk", "assessment", "finding", "assessment", "incident",
                             "assessment", "treatment", "treatment", "treatment", "patch",
                             "assessment", "incident", "review", "review"]
    assert steps(events, "inherent")[:3] == [(None, "low"), ("low", "high"), ("high", "high")]
    assert steps(events, "residual")[:3] == [(None, "low"), ("low", "high"), ("high", "moderate")]
    assert [e["title"].split(".")[0] for e in events[6:9]] == [
        "Treatment planned", "Treatment started", "Treatment completed"]
    assert events[2]["happened_at"] == FINDING["detected_at"]
    assert events[4]["happened_at"] == INCIDENT["detected_at"]
    assert events[-1]["page"] == f"/ui/reviews/{review}"
    # The last step of the story is what the register says now.
    now = send(client, f"/risks/{risk}", method="GET")
    assert steps(events, "inherent")[-1][1] == now["inherent_level"]
    assert steps(events, "residual")[-1][1] == now["residual_level"]


def test_duplicates_add_nothing_and_updates_are_shown(client):
    risk = new_risk(client)
    send(client, "/webhooks/finding", FINDING, HOOK)
    waiting = {**INCIDENT, "contained_at": None,
               "containment": {**INCIDENT["containment"], "status": "pending_approval"}}
    send(client, "/webhooks/incident", waiting, HOOK)
    before = story(client, risk)
    send(client, "/webhooks/finding", FINDING, HOOK)
    send(client, "/webhooks/incident", waiting, HOOK)
    assert story(client, risk) == before
    send(client, "/webhooks/incident", INCIDENT, HOOK)
    events = story(client, risk)
    assert len(events) == len(before) + 1
    assert events[-1]["title"].startswith("Incident updated by the sender")
    assert "Newest known containment: block ip, executed" in events[-2]["detail"]


def test_levels_of_two_methods_are_not_compared(client):
    risk = new_risk(client)
    send(client, f"/risks/{risk}/recalculate", nist("moderate", "low", "high"))
    send(client, f"/risks/{risk}/recalculate", {
        "method": "cramm", "rationale": "Synthetic",
        "inputs": {"asset_value": 8, "threat": "high", "vulnerability": "high"}})
    assert [before for before, _ in steps(story(client, risk), "inherent")] == [None, None]


def test_a_removed_control_stays_in_the_story(client):
    upload(client)
    risk = new_risk(client)
    send(client, f"/risks/{risk}/controls", {"control_id": "CTL-11"})
    reply = client.delete(f"/api/v1/risks/{risk}/controls/CTL-11", headers=CISO)
    assert reply.status_code in (200, 204), reply.text
    assert [e["title"] for e in story(client, risk)[1:]] == [
        "Compliance control linked: CTL-11", "Compliance control link removed: CTL-11"]


def accepted(client) -> tuple[str, dict]:
    risk = new_risk(client)
    send(client, f"/risks/{risk}/recalculate", nist("moderate", "low", "high"))
    row = send(client, f"/risks/{risk}/treatments", {
        "strategy": "accept", "reason": "Synthetic reason", "valid_until": day(30)})
    assert story(client, risk)[-1]["title"] == "Acceptance requested from the CISO"
    send(client, f"/approvals/{row['approval_id']}/decision", SIGN)
    return risk, row


def test_a_signed_acceptance(client):
    risk, row = accepted(client)
    request, decision = story(client, risk)[-2:]
    assert request["detail"] == "Synthetic reason"
    assert decision["kind"] == "decision" and decision["detail"] == SIGN["rationale"]
    assert decision["title"] == f"Acceptance approved by {SIGN['approver_name']}"
    assert decision["page"] == f"/ui/approvals/{row['approval_id']}"


def test_a_changed_signature_is_not_shown_as_good(client, database):
    risk, _ = accepted(client)
    engine = create_engine(database)
    with engine.begin() as connection:
        connection.execute(text("UPDATE approvals SET rationale = 'changed'"))
    engine.dispose()
    assert "seal does not match" in story(client, risk)[-1]["detail"]


def test_other_risks_stay_out(client):
    risk = new_risk(client)
    other = new_risk(client, title="Other", stride=None)
    send(client, f"/risks/{risk}/recalculate", nist("moderate", "low", "high"))
    send(client, "/webhooks/finding", FINDING, HOOK)
    assert kinds(story(client, other)) == ["risk"]


def test_who_can_read_it(client):
    risk = new_risk(client)
    path = f"/api/v1/risks/{risk}/timeline"
    assert client.get(path).status_code == 401
    assert client.get(path, headers={"X-API-Key": "test-red"}).status_code == 403
    assert client.get(f"/ui/risks/{risk}/timeline").url.path == "/ui/login"
    assert client.get(f"/api/v1/risks/{uuid4()}/timeline", headers=CISO).status_code == 404


@pytest.mark.parametrize("database", ["sqlite"], indirect=True)
def test_the_page(client):
    Demo(client, "test-grc", "test-admin").run(lambda *_: None)
    client.post("/ui/login", data={"key": "test-grc"})
    for row in send(client, "/risks", method="GET"):
        path = f"/ui/risks/{row['risk_id']}"
        assert f'href="{path}/timeline"' in client.get(path).text
        page = client.get(f"{path}/timeline")
        assert page.status_code == 200
        assert page.text.count("<li>") == len(story(client, row["risk_id"]))
    evil = new_risk(client, title="<script>x</script>", description="<b>y</b>")
    page = client.get(f"/ui/risks/{evil}/timeline").text
    assert "<script>x" not in page and "<b>y" not in page
    assert client.get(f"/ui/risks/{uuid4()}/timeline").status_code == 404
