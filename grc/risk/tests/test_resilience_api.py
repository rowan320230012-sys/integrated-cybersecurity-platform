"""M12 through the API and the screens, on both databases."""
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pypdfium2
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError

from grc.risk.app.domain.report import Report, Section, to_pdf
from grc.risk.app.ingestion.fixtures import load_assets, load_finding, load_incident
from grc.risk.tests.test_resilience import CLEAR, STEPS, TERMS, VAGUE

CISO, ADMIN = {"X-API-Key": "test-grc"}, {"X-API-Key": "test-admin"}
HOOK = {"X-API-Key": "test-webhook"}
API = "/api/v1"
ASSETS = {asset.hostname: str(asset.asset_id) for asset in load_assets().values()}
WEB = ASSETS["web-portal-01"]  # tier 1: MTD 60, RTO 30, WRT 15
INCIDENT = load_incident().model_dump(mode="json")
URL = f"{API}/incidents/{INCIDENT['incident_id']}"


@pytest.fixture
def api(client):
    client.headers.update(CISO)
    return client


def ok(reply, status=201):
    assert reply.status_code == status, reply.text
    return reply.json()


def refused(reply, status, code):
    assert (reply.status_code, reply.json()["error"]["code"]) == (status, code), reply.text


def ago(**time) -> str:
    return (datetime.now(timezone.utc) - timedelta(**time)).isoformat()


def day(offset=0) -> str:
    return (datetime.now(timezone.utc).date() + timedelta(days=offset)).isoformat()


def actions(api) -> list[str]:
    return [row["action"] for row in api.get(f"{API}/audit-log").json()]


# --- Services, plans, sites ---

SERVICE = {"name": "Online payments", "owner": "Payments", "criticality_tier": 1,
           "mtd_minutes": 60, "asset_ids": [ASSETS["mobile-api-01"]], "rationale": "Synthetic"}


def tiers(api) -> dict:
    return {row["hostname"]: row for row in api.get(f"{API}/criticality").json()}


def test_a_critical_service_raises_the_systems_behind_it(api):
    assert tiers(api)["mobile-api-01"]["effective_tier"] == 2
    service = ok(api.post(f"{API}/business-services", json=SERVICE))
    mine = next(a for a in service["assets"] if a["hostname"] == "mobile-api-01")
    assert service["status"] == "GAPS" and mine["direct"]
    assert mine["problems"][0] == "RTO + WRT = 180 min, MTD of the service 60 min"
    row = tiers(api)["mobile-api-01"]
    assert (row["registry_tier"], row["effective_tier"]) == (2, 1)
    assert "Online payments (service)" in row["raised_by"]
    path = f"{API}/business-services/{service['service_id']}/retire"
    assert ok(api.post(path), 200)["retired"]
    refused(api.post(path), 409, "ALREADY_RETIRED")
    refused(api.post(f"{API}/business-services/{uuid4()}/retire"), 404, "NOT_FOUND")
    assert tiers(api)["mobile-api-01"]["effective_tier"] == 2
    assert api.get(f"{API}/business-services").json() == []
    assert {"service.create", "service.retire"} <= set(actions(api))


def test_wrong_services_are_refused(api):
    path = f"{API}/business-services"
    refused(api.post(path, json={**SERVICE, "asset_ids": [str(uuid4())]}), 422, "UNKNOWN_ASSET")
    refused(api.post(path, json={**SERVICE, "asset_ids": [WEB, WEB]}), 422, "SAME_ASSET_TWICE")
    for change in ({"criticality_tier": 5}, {"mtd_minutes": 0}, {"asset_ids": []}, {"name": " "}):
        assert api.post(path, json={**SERVICE, **change}).status_code == 422


PLAN = {"asset_id": WEB, "owner": "Ops", "steps": STEPS, "backup_interval_minutes": 5}


def test_valid_and_invalid_plans(api):
    path = f"{API}/recovery-plans"
    assert ok(api.post(path, json=PLAN))["result"]["status"] == "VALID_WITH_GAPS"
    slow = {**PLAN, "steps": [{**STEPS[0], "minutes": 90}]}
    bad = ok(api.post(path, json=slow))
    assert bad["result"]["status"] == bad["status_then"] == "INVALID"
    assert {c["id"] for c in bad["result"]["checks"] if c["kind"] == "rule"
            and not c["passed"]} >= {"restore_within_rto", "total_within_mtd"}
    assert [p["id"] for p in api.get(path).json()] == [bad["id"]]  # only the newest counts
    # A longer MTD in the BIA is used at once; what was true then stays.
    ok(api.post(f"{API}/bia/assess", json={"asset_id": WEB, "mtd_minutes": 200, "rto_minutes": 100,
                                    "wrt_minutes": 15, "rpo_minutes": 60, "rationale": "S"}))
    now = api.get(f"{path}/{WEB}").json()[0]
    assert (now["status_then"], now["result"]["status"]) == ("INVALID", "VALID_WITH_GAPS")
    assert {"plan.invalid", "plan.valid_with_gaps"} <= set(actions(api))
    future = {"tested_on": day(2), "passed": True, "restore_minutes": 1, "resume_minutes": 1}
    refused(api.post(path, json={**PLAN, "last_test": future}), 422, "DATE_IN_THE_FUTURE")
    refused(api.post(path, json={**PLAN, "asset_id": str(uuid4())}), 422, "UNKNOWN_ASSET")


def test_site_recommendation_is_saved(api):
    options = [{"site_type": "hot", "provider": "A", "ready_minutes": 10, "data_loss_minutes": 0,
                "yearly_cost": 900}]
    path = f"{API}/recovery/recommend"
    body = {"asset_id": WEB, "budget": 1000, "options": options}
    assert ok(api.post(path, json=body))["result"]["recommended"] == "hot"
    none = ok(api.post(path, json={**body, "budget": 899}))
    assert none["result"]["text"].startswith("No feasible site")
    saved = api.get(f"{API}/recovery/recommendations", params={"asset_id": WEB}).json()
    assert [r["budget"] for r in saved] == [899, 1000]
    assert api.post(path, json={**body, "options": []}).status_code == 422


# --- Vendors ---

@pytest.fixture
def vendor(api) -> str:
    row = ok(api.post(f"{API}/vendors", json={"name": "HostCo", "service": "Hosting",
                                              "contact": "ops@example.test", "asset_ids": [WEB]}))
    assert row["status"] == "NO_SLA"
    return f"{API}/vendors/{row['vendor_id']}"


def terms(**changes):
    return {**TERMS, "valid_from": day(-10), "valid_until": day(10), **changes}


def test_sla_gaps_are_calculated_now(api, vendor):
    body = {"source_name": "Contract", "text": CLEAR, "terms": terms()}
    assert ok(api.post(f"{vendor}/sla", json=body))["status"] == "OK"
    row = ok(api.post(f"{vendor}/sla", json={**body, "terms": terms(resolution_minutes=45)}))
    assert [g["id"] for g in row["sla"]["gaps"]] == ["resolution_above_rto"]
    ok(api.post(f"{API}/bia/assess", json={"asset_id": WEB, "mtd_minutes": 60, "rto_minutes": 45,
                                    "wrt_minutes": 15, "rpo_minutes": 5, "rationale": "S"}))
    assert ok(api.get(vendor), 200)["status"] == "OK"
    row = ok(api.post(f"{vendor}/sla", json={**body, "text": VAGUE}))
    assert row["status"] == "GAPS" and row["sla"]["scan"]["topics"]["penalty"] == "flagged"


def test_measured_downtime(api, vendor):
    ok(api.post(f"{vendor}/sla", json={"source_name": "C", "text": CLEAR, "terms": terms()}))
    path = f"{vendor}/measurements"
    body = {"period_start": day(-10), "period_end": day(-1), "downtime_minutes": 14}
    assert ok(api.post(path, json=body))["result"]["met"] is True
    refused(api.post(path, json=body), 409, "CONFLICT")
    worse = {**body, "period_end": day(-2), "downtime_minutes": 13}  # 9 days allow 12.96 min
    assert ok(api.post(path, json=worse))["result"]["met"] is False
    assert api.get(vendor).json()["status"] == "GAPS"
    refused(api.post(path, json={**body, "period_end": day(2)}), 422, "DATE_IN_THE_FUTURE")
    refused(api.post(path, json={**body, "period_start": day(0), "period_end": day(-1)}), 422,
            "WRONG_PERIOD")
    refused(api.post(path, json={**body, "period_start": day(-1), "downtime_minutes": 1441}), 422,
            "WRONG_DOWNTIME")


def upload(api, vendor, name, content, sent=None):
    import json
    return api.post(f"{vendor}/sla/file", files={"file": (name, content)},
                    data={"terms": json.dumps(sent or terms())})


def test_uploaded_files(api, vendor):
    pdf = to_pdf(Report(title="SLA", facts={}, sections=[
        Section(title="Terms", text=CLEAR.split("\n"))]))
    for name, content in (("sla.txt", CLEAR.encode()), ("sla.pdf", pdf)):
        row = ok(upload(api, vendor, name, content))
        assert row["sla"]["source_name"] == name and row["status"] == "OK", row
    refused(upload(api, vendor, "a.pdf", b"%PDF-1.4 broken"), 422, "UNREADABLE_FILE")
    refused(upload(api, vendor, "a.txt", b"\xff\xfe\x00broken text here"), 422, "UNREADABLE_FILE")
    refused(upload(api, vendor, "a.docx", CLEAR.encode()), 422, "UNSUPPORTED_FILE")
    refused(upload(api, vendor, "a.txt", b"short"), 422, "NO_TEXT")
    refused(upload(api, vendor, "a.txt", b"a" * 2_000_001), 422, "FILE_TOO_LARGE")
    assert upload(api, vendor, "a.txt", CLEAR.encode(), {"x": 1}).status_code == 422
    assert upload(api, vendor, "a.txt", CLEAR.encode() + b"\x00").status_code == 201


def test_a_retired_vendor_takes_no_new_sla(api, vendor):
    assert ok(api.post(f"{vendor}/retire"), 200)["retired"]
    refused(api.post(f"{vendor}/sla", json={"source_name": "C", "text": CLEAR,
                                            "terms": terms()}), 409, "ALREADY_RETIRED")
    refused(api.get(f"{API}/vendors/{uuid4()}"), 404, "NOT_FOUND")


# --- Breach clocks ---

FACTS = {"regimes": ["gdpr", "egypt_pdpl"], "risk_to_people": "high", "national_security": False,
         "reason": "Synthetic"}


def case(**changes):
    return {"asset_id": WEB, "title": "Leak", "aware_at": ago(hours=1), "assessment": FACTS,
            **changes}


def statuses(row) -> dict:
    return {f"{c['regime']}.{c['duty']}": c["status"] for c in row["clocks"]}


def test_a_breach_from_start_to_close(api):
    row = ok(api.post(f"{API}/breaches", json=case()))
    path = f"{API}/breaches/{row['case_id']}"
    assert statuses(row) == {"gdpr.authority": "RUNNING", "gdpr.people": "NO_FIXED_DEADLINE",
                             "egypt_pdpl.authority": "RUNNING", "egypt_pdpl.people": "WAITING"}
    assert 70 * 3600 < row["clocks"][0]["seconds_left"] <= 71 * 3600
    assert row["call_now"]["Incident manager"] == "Nobody assigned"

    def notice(regime, duty, **more):
        return api.post(f"{path}/notices", json={
            "regime": regime, "duty": duty, "sent_at": ago(seconds=1), "reference": "R1", **more})
    refused(notice("egypt_pdpl", "people"), 409, "TOO_EARLY")
    refused(notice("gdpr", "nobody"), 422, "NO_SUCH_DUTY")
    refused(notice("gdpr", "authority", sent_at=ago(hours=2)), 422, "WRONG_TIME")
    refused(notice("gdpr", "authority", sent_at=ago(hours=-1)), 422, "WRONG_TIME")
    refused(api.post(f"{path}/close", json={"reason": "Done"}), 409, "OPEN_DUTIES")
    assert statuses(ok(notice("gdpr", "authority"), 200))["gdpr.authority"] == "SENT_ON_TIME"
    refused(notice("gdpr", "authority"), 409, "ALREADY_NOTIFIED")
    ok(notice("gdpr", "people"), 200)
    row = ok(notice("egypt_pdpl", "authority", sent_at=ago(minutes=1)), 200)
    assert statuses(row)["egypt_pdpl.people"] in ("RUNNING", "WARNING")
    refused(api.post(f"{path}/assessment", json={**FACTS, "regimes": ["gdpr"]}), 409,
            "ALREADY_NOTIFIED")
    ok(notice("egypt_pdpl", "people"), 200)
    done = ok(api.post(f"{path}/close", json={"reason": "Done"}), 200)
    assert (done["status"], done["call_now"]) == ("CLOSED", {})
    refused(api.post(f"{path}/assessment", json=FACTS), 409, "CASE_CLOSED")
    assert [e["kind"] for e in done["events"]] == ["assessed", *["notified"] * 4, "closed"]


def test_a_late_gdpr_notice_needs_its_reasons(api):
    row = ok(api.post(f"{API}/breaches", json=case(aware_at=ago(hours=80))))
    assert statuses(row)["gdpr.authority"] == "OVERDUE" and "CISO" in row["call_now"]
    path = f"{API}/breaches/{row['case_id']}/notices"
    body = {"regime": "gdpr", "duty": "authority", "sent_at": ago(hours=1), "reference": "R"}
    refused(api.post(path, json=body), 422, "LATE_REASON_NEEDED")
    row = ok(api.post(path, json={**body, "late_reason": "Synthetic"}), 200)
    assert statuses(row)["gdpr.authority"] == "SENT_LATE"


def test_a_new_assessment_changes_the_clocks_and_keeps_history(api):
    row = ok(api.post(f"{API}/breaches", json=case()))
    row = ok(api.post(f"{API}/breaches/{row['case_id']}/assessment", json={
        **FACTS, "risk_to_people": "unlikely", "national_security": True}), 200)
    assert statuses(row)["gdpr.authority"] == "NOT_NEEDED"
    assert statuses(row)["egypt_pdpl.authority"] == "IMMEDIATE"
    assert len(row["events"]) == 2


def test_wrong_cases_are_refused(api):
    path = f"{API}/breaches"
    refused(api.post(path, json=case(aware_at=ago(hours=-1))), 422, "DATE_IN_THE_FUTURE")
    refused(api.post(path, json=case(incident_id=str(uuid4()))), 422, "UNKNOWN_INCIDENT")
    assert api.post(path, json=case(aware_at="2026-12-01T10:00:00+02:00")).status_code == 422
    assert api.post(path, json=case(assessment={**FACTS, "regimes": ["x"]})).status_code == 422
    refused(api.get(f"{path}/{uuid4()}"), 404, "NOT_FOUND")
    body = {k: v for k, v in case().items() if k != "asset_id"}
    refused(api.post(f"{URL}/breach-clocks", json=body), 404, "NOT_FOUND")


def test_csirt_people(api):
    person = {"person": "Mona", "contact": "100", "backup": "Ali"}
    refused(api.put(f"{API}/csirt/ciso", json={**person, "backup": "mona"}), 422, "SAME_PERSON")
    assert api.put(f"{API}/csirt/cook", json=person).status_code == 422
    ok(api.put(f"{API}/csirt/ciso", json=person), 200)
    team = ok(api.put(f"{API}/csirt/ciso", json={**person, "person": "Sara"}), 200)
    assert team["people"]["ciso"]["person"] == "Sara" and len(team["gaps"]) == 4


# --- After-action reviews ---

RESOLVED = {**INCIDENT, "resolved_at": "2026-12-01T16:00:00Z"}
SIGN = {"signer_name": "CISO", "rationale": "Agreed"}


def rules(review) -> set:
    return {r["rule"] for r in review["content"]["recommendations"]}


def test_review_uses_the_real_state(api):
    ok(api.post("/webhooks/incident", json=INCIDENT, headers=HOOK))
    ok(api.post("/webhooks/finding", json=load_finding().model_dump(mode="json"), headers=HOOK))
    draft = ok(api.post(f"{URL}/aar", json={"notes": "We were slow"}))
    metrics = {m["name"]: (m["seconds"], m["result"]) for m in draft["content"]["metrics"]}
    # 10:04:00 first event, 10:05:30 detected, 10:12:00 contained
    assert metrics == {"mttd": (90, "MET"), "mttc": (390, "MET"), "mttr": (None, "NOT_AVAILABLE")}
    assert {"time_missing", "finding_open", "plan_missing", "csirt_gap"} <= rules(draft)
    refused(api.post(f"{API}/aars/{draft['aar_id']}/sign", json=SIGN), 409,
            "INCIDENT_NOT_RESOLVED")
    ok(api.post(f"{API}/recovery-plans", json=PLAN))
    finding = load_finding()
    ok(api.post(f"{API}/findings/{finding.finding_id}/patch", json={
        "result": "verified", "checked_at": ago(seconds=1), "evidence": "Synthetic"}))
    second = ok(api.post(f"{URL}/aar", json={}))
    assert second["version"] == 2
    assert not {"plan_missing", "finding_open"} & rules(second)
    assert draft == ok(api.get(f"{API}/aars/{draft['aar_id']}"), 200)  # version 1 is unchanged


def test_only_the_ciso_signs_and_changes_show(api, database):
    sent = {**RESOLVED, "mttc_sec": 5}
    ok(api.post("/webhooks/incident", json=sent, headers=HOOK))
    ok(api.post(f"{URL}/breach-clocks", json={
        "title": "Leak", "aware_at": ago(hours=80), "assessment": FACTS}))
    review = ok(api.post(f"{URL}/aar", json={}))
    assert review["content"]["differences"] == ["MTTC: Blue sent 5.0 s, the times give 390.0 s"]
    assert "mttr_missed" in rules(review) and "notice_problem" in rules(review)
    path = f"{API}/aars/{review['aar_id']}"
    refused(api.post(f"{path}/sign", json=SIGN, headers=ADMIN), 403, "CISO_ONLY")
    signed = ok(api.post(f"{path}/sign", json=SIGN), 200)
    assert (signed["status"], signed["seal_status"]) == ("SIGNED", "valid")
    refused(api.post(f"{path}/sign", json=SIGN), 409, "ALREADY_SIGNED")
    assert "aar.sign" in actions(api)
    engine = create_engine(database)
    with engine.begin() as db:
        db.execute(text("UPDATE after_action_reviews SET signer_name = 'Someone'"))
    assert api.get(path).json()["seal_status"] == "broken"
    with pytest.raises(IntegrityError), engine.begin() as db:
        db.execute(text("UPDATE after_action_reviews SET seal = NULL"))
    engine.dispose()


def test_an_outdated_review_cannot_be_signed(api):
    ok(api.post("/webhooks/incident", json={**RESOLVED, "confidence": 0.5}, headers=HOOK))
    old = ok(api.post(f"{URL}/aar", json={}))
    ok(api.post("/webhooks/incident", json=RESOLVED, headers=HOOK), 200)
    assert api.get(f"{API}/aars/{old['aar_id']}").json()["incident_changed"]
    refused(api.post(f"{API}/aars/{old['aar_id']}/sign", json=SIGN), 409, "OUTDATED")
    new = ok(api.post(f"{URL}/aar", json={}))
    refused(api.post(f"{API}/aars/{old['aar_id']}/sign", json=SIGN), 409, "OUTDATED")
    ok(api.post(f"{API}/aars/{new['aar_id']}/sign", json=SIGN), 200)


def test_mean_response_times_leave_missing_times_out(api):
    empty = ok(api.get(f"{API}/response-times"), 200)
    assert empty["mean_seconds"] == {"mttd": None, "mttc": None, "mttr": None}
    ok(api.post("/webhooks/incident", json=INCIDENT, headers=HOOK))
    other = {**INCIDENT, "incident_id": str(uuid4()), "first_event_at": None,
             "contained_at": "2026-12-01T10:25:30Z"}
    ok(api.post("/webhooks/incident", json=other, headers=HOOK))
    found = ok(api.get(f"{API}/response-times"), 200)
    assert found["mean_seconds"] == {"mttd": 90, "mttc": (390 + 1200) / 2, "mttr": None}
    assert found["counted"] == {"mttd": 1, "mttc": 2, "mttr": 0}
    assert found["missed_target"] == {"mttd": 0, "mttc": 1, "mttr": 0}


def pdf_words(reply) -> str:
    assert reply.headers["content-type"] == "application/pdf"
    document = pypdfium2.PdfDocument(reply.content)
    return " ".join(" ".join(page.get_textpage().get_text_range() for page in document).split())


def test_pdf_and_json_reports_say_the_same(api, vendor):
    ok(api.post(f"{vendor}/sla", json={"source_name": "C", "text": VAGUE, "terms": terms()}))
    ok(api.post(f"{API}/business-services", json=SERVICE))
    ok(api.post(f"{API}/recovery-plans", json=PLAN))
    ok(api.post("/webhooks/incident", json=RESOLVED, headers=HOOK))
    ok(api.post(f"{URL}/breach-clocks", json={"title": "Leak", "aware_at": ago(hours=1),
                                              "assessment": FACTS}))
    review = ok(api.post(f"{URL}/aar", json={"notes": "Lesson one"}))
    for path in (f"{API}/aars/{review['aar_id']}/report", f"{API}/reports/continuity"):
        report = ok(api.get(f"{path}.json"), 200)
        shown = pdf_words(api.get(f"{path}.pdf"))
        assert report["title"] in shown
        for section in report["sections"]:
            assert section["title"] in shown
            for row in section["rows"]:
                assert row[0].split()[0] in shown
    assert "DRAFT, not signed" in pdf_words(api.get(f"{API}/aars/{review['aar_id']}/report.pdf"))


@pytest.mark.parametrize("path", ["business-services", "criticality", "recovery-plans", "vendors",
                                  "breaches", "csirt", "aars", "response-times", "breach-rules",
                                  "recovery/recommendations", "reports/continuity.pdf"])
def test_other_keys_are_refused(client, path):
    assert client.get(f"{API}/{path}").status_code == 401
    for key, status in (("test-red", 403), ("test-blue", 403), ("test-webhook", 401)):
        assert client.get(f"{API}/{path}", headers={"X-API-Key": key}).status_code == status


# --- Screens ---

@pytest.fixture
def browser(client):
    client.post("/ui/login", data={"key": "test-grc"})
    return client


def shows(page, *parts, status=200):
    assert page.status_code == status, page.text
    for part in parts:
        assert part in page.text, part
    return page


def test_continuity_screens(browser):
    shows(browser.post("/ui/continuity/services", data={
        "name": "Payments <b>", "owner": "Ops", "criticality_tier": "1", "mtd_minutes": "60",
        f"asset:{ASSETS['mobile-api-01']}": "on", "rationale": "S"}),
        "Payments &lt;b&gt;", "Mission-critical")
    shows(browser.post("/ui/continuity/services", data={"name": "x"}), 'role="alert"', status=422)
    plan = {"owner": "Ops", "steps": "restore | 25 | Ops | Start\nresume | 10 | Ops | Check",
            "backup_interval_minutes": "5", "doc:bia": "on", "tested_on": day(), "passed": "yes",
            "test_restore": "20", "test_resume": "5"}
    path = f"/ui/continuity/{WEB}"
    shows(browser.post(f"{path}/plan", data=plan), "Valid with gaps", "Total 25 + 10 = 35 min")
    shows(browser.post(f"{path}/plan", data={**plan, "steps": "restore | 99 | Ops | Start"}),
          "Invalid", "Earlier plans")
    shows(browser.post(f"{path}/plan", data={**plan, "steps": "restore 25"}), "in this line",
          status=422)
    shows(browser.post(f"{path}/sites", data={"budget": "100", "options":
                                              "hot | A | 10 | 0 | 90\ncold | B | 999 | 0 | 1"}),
          "Hot site from A", "Too slow")
    shows(browser.post(f"{path}/sites", data={"budget": "1", "options": "hot | A | 10 | 0 | x"}),
          'role="alert"', status=422)


def test_vendor_screens(browser):
    page = shows(browser.post("/ui/vendors", data={"name": "HostCo", "service": "Hosting",
                                                   "contact": "x", f"asset:{WEB}": "on"}),
                 "No SLA recorded yet")
    path, form = page.url.path, {k: str(v) for k, v in terms(resolution_minutes=99).items()}
    shows(browser.post(f"{path}/sla", data={**form, "text": VAGUE, "source_name": "C"},
                       files={"file": ("", b"")}), "the vendor may take 99 min", "sole discretion")
    shows(browser.post(f"{path}/sla", data=form, files={"file": ("new.txt", CLEAR.encode())}),
          "Current SLA: new.txt")
    shows(browser.post(f"{path}/sla", data={**form, "uptime_percent": "abc", "text": CLEAR}),
          'role="alert"', status=422)
    shows(browser.post(f"{path}/measurements", data={
        "period_start": day(-10), "period_end": day(-1), "downtime_minutes": "15"}), "99.8958%")
    shows(browser.post(f"{path}/retire"), "No vendors yet")


def test_breach_screens(browser):
    known = ago(hours=80)[:16]
    page = shows(browser.post("/ui/breaches/new", data={
        "asset_id": WEB, "incident_id": "", "title": "Leak", "aware_at": known,
        "regime:gdpr": "on", "risk_to_people": "high", "reason": "S"}),
        "Overdue", "late", 'http-equiv="refresh"', "The registry lists Egypt PDPL")
    path = page.url.path
    notice = {"regime": "gdpr", "duty": "authority", "reference": "R1", "late_reason": "",
              "sent_at": ago(hours=1)[:16]}
    shows(browser.get(f"{path}/notice?regime=gdpr&duty=authority"), "Article 33(1)")
    shows(browser.post(f"{path}/notice", data=notice), "This notice is late", status=422)
    shows(browser.post(f"{path}/notice", data={**notice, "late_reason": "Synthetic"}),
          "Sent late", "Late because: Synthetic")
    shows(browser.post(f"{path}/close", data={"reason": "x"}), "Still open", status=422)
    shows(browser.post(f"{path}/assessment", data={"risk_to_people": "risk", "reason": "S",
                                                   "regime:gdpr": "on"}), "Not needed")
    shows(browser.post(f"{path}/close", data={"reason": "Finished"}), "Closed", "Finished")
    shows(browser.get("/ui/breaches"), "Leak", "Executive Regulations Article 5")
    assert browser.get(f"{path}/unknown").status_code == 404
    shows(browser.post("/ui/breaches/new", data={"title": "x"}), 'role="alert"', status=422)
    shows(browser.post("/ui/csirt/ciso", data={"person": "Mona", "contact": "1", "backup": "Ali"}),
          "Mona, 1. Backup: Ali")


def test_review_screens(browser):
    ok(browser.post("/webhooks/incident", json=RESOLVED, headers=HOOK))
    shows(browser.get("/ui/reviews"), "1 min 30 s", "Write a review")
    page = shows(browser.post(f"/ui/incidents/{INCIDENT['incident_id']}/review",
                              data={"notes": "Lesson"}), "DRAFT, not signed", "Lesson", "Missed")
    path = page.url.path
    assert "Lesson" in pdf_words(browser.get(f"{path}/report.pdf"))
    assert browser.get(f"{path}/report.json").json()["title"] == "After-Action Review"
    shows(browser.post(f"{path}/sign", data={"signer_name": " "}), 'role="alert"', status=422)
    shows(browser.post(f"{path}/sign", data=SIGN), "Signed by CISO", "Seal: Valid")
    for name in ("reports/continuity.pdf", "reports/continuity.json"):
        assert browser.get(f"/ui/{name}").status_code == 200
