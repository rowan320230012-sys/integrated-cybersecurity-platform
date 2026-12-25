"""The risk part's hand-over file, decisions with history, and Arabic wording."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from grc.compliance import analysis, ingest, inputs, mapping, registry, store
from grc.compliance.facets import detect
from grc.compliance.samples.make_sample_pdf import make_pdf

SAMPLE = json.loads((inputs.FIXTURES / "finding_sample.json").read_text(encoding="utf-8"))
INCIDENT = json.loads((inputs.FIXTURES / "incident_sample.json").read_text(encoding="utf-8"))


def export(patch=None, **change) -> bytes:
    return json.dumps({
        "schema": "risk-export/0.1 (proposed, not agreed)", "generated_at": "2026-12-25T10:00:00Z",
        "findings": [{"finding": SAMPLE, "patch_status": patch}], "incidents": [INCIDENT],
        "risks": [{"risk_id": "r-1", "title": "Portal data leak", "hostname": "web-portal-01",
                   "method": "nist_sp_800_30", "inherent_level": "high", "residual_level": "low",
                   "control_ids": ["CTL-11"], "treatments": [{"strategy": "mitigate", "state": "PLANNED"}]}],
        "policy_exceptions": [{"policy": "POL-ACCESS", "hostname": "dc-01", "valid_until": "2999-01-01"},
                              {"policy": "POL-DATA", "hostname": "dc-01", "valid_until": "2020-01-01"}],
        "something_new": 1, **change}).encode()


def test_samples_are_used_until_the_risk_file_arrives():
    assert inputs.risks()[1] == "compliance mock" and len(inputs.findings()) == 4
    inputs.receive(export(), "file")
    assert [f["source"] for f in inputs.findings()] == ["risk part"]  # never mixed with samples
    trace = analysis.trace("CTL-11")
    assert [r["risk_id"] for r in trace["risk_items"]] == ["r-1"] and trace["risk_source"] == "risk part"
    assert {e["type"] for e in trace["evidence"]} == {"Red finding", "Blue incident"}
    store.forget_risk_export()
    assert len(inputs.findings()) == 4


def test_a_verified_patch_clears_the_drift_and_a_failed_one_does_not():
    for patch, state in ((None, "drifted"), ("failed", "drifted"), ("verified", "implemented")):
        inputs.receive(export(patch), "file")
        assert analysis.control_states()["CTL-11"] == state
    assert analysis.trace("CTL-11")["evidence"][0]["patched"]  # still shown as evidence


def test_expired_exceptions_are_not_shown():
    inputs.receive(export(), "file")
    assert [e["policy"] for e in inputs.policy_exceptions()] == ["POL-ACCESS"]


@pytest.mark.parametrize("data", [b"", b"[]", b"{}", export(schema="risk-export/0.2"), export(findings=[{}]),
                                  export(risks=None), b" " * (inputs.MAX_BYTES + 1)],
                         ids=["empty", "list", "object", "version", "finding", "risks", "large"])
def test_a_bad_file_changes_nothing(data):
    inputs.receive(export(), "file")
    with pytest.raises(ValueError):
        inputs.receive(data, "file")
    assert inputs.risk_state()["data"]["risks"][0]["risk_id"] == "r-1"


@pytest.fixture
def risk_part(monkeypatch):
    """A small local server in place of the risk part."""
    reply = {"status": 200, "body": export()}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            reply["path"], reply["key"] = self.path, self.headers["X-API-Key"]
            self.send_response(reply["status"])
            if reply["status"] == 302:
                self.send_header("Location", "http://127.0.0.1:1/")
            self.end_headers()
            self.wfile.write(reply["body"])

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("RISK_URL", f"http://127.0.0.1:{server.server_port}/")
    monkeypatch.setenv("GRC_COMPLIANCE_KEY", "test-link")
    yield reply
    server.shutdown()
    server.server_close()


def test_fetch_sends_the_key_and_saves(client, risk_part):
    assert "Received 1 risks" in client.post("/risk", data={"action": "fetch"}).text
    assert (risk_part["path"], risk_part["key"]) == ("/api/v1/compliance/evidence", "test-link")
    assert "Portal data leak" in client.get("/risk").text
    assert "Exception signed by the CISO: dc-01" in client.get("/policies").text


@pytest.mark.parametrize("status", [302, 401, 500])
def test_a_refused_fetch_keeps_the_last_copy(client, risk_part, status):
    client.post("/risk", data={"action": "fetch"})
    risk_part["status"] = status
    assert f"status {status}" in client.post("/risk", data={"action": "fetch"}).text
    assert inputs.risk_state()


def test_risk_part_off_or_not_configured(client, monkeypatch):
    assert "RISK_URL is not set" in client.post("/risk", data={"action": "fetch"}).text
    monkeypatch.setenv("RISK_URL", "http://127.0.0.1:1")
    assert "does not answer" in client.post("/risk", data={"action": "fetch"}).text


def test_upload_and_forget_on_the_screen(client):
    reply = client.post("/risk", data={"action": "upload"}, files={"file": ("r.json", export(), "application/json")})
    assert "Received 1 risks" in reply.text
    assert "samples are used again" in client.post("/risk", data={"action": "forget"}).text
    assert "Not received" in client.post("/risk", data={"action": "upload"}).text


def test_a_control_state_can_change_and_keeps_its_history(client):
    assert any(g["facet"] == "access.mfa" for g in analysis.gaps("PCI-DSS"))
    form = {"control_id": "CTL-02", "status": "implemented", "reviewer": "A. Student", "note": "rolled out"}
    assert "CTL-02 is now recorded" in client.post("/controls", data=form).text
    assert not any(g["facet"] == "access.mfa" for g in analysis.gaps("PCI-DSS"))
    client.post("/controls", data={**form, "status": "partial", "note": "two admins left"})
    changed = next(c for c in analysis.controls() if c["control_id"] == "CTL-02")
    assert [h["status"] for h in changed["changes"]] == ["implemented", "partial"]
    for bad in ({"control_id": "CTL-99"}, {"status": "drifted"}, {"note": " "}):
        assert "Not saved" in client.post("/controls", data={**form, **bad}).text


def test_a_state_change_does_not_hide_drift():
    analysis.set_control("CTL-11", "implemented", "A. Student", "we think it is fine")
    assert analysis.control_states()["CTL-11"] == "drifted"


def test_a_changed_decision_keeps_the_earlier_one(client):
    item = mapping.mappings("GDPR", "EGYPT-PDPL")[0]["id"]
    analysis.decide(item, "approved", "A", "same duty")
    analysis.decide(item, "rejected", "B", "scope differs")
    review = store.reviews()[item]
    assert review["status"] == "rejected" and [e["reviewer"] for e in review["earlier"]] == ["A"]
    assert "Earlier: approved, A" in client.get("/mappings?a=GDPR&b=EGYPT-PDPL").text


def test_a_decision_saved_before_the_log_existed_is_kept():
    item = mapping.mappings("GDPR", "EGYPT-PDPL")[0]["id"]
    with store.connect() as con:
        con.execute("INSERT INTO reviews VALUES(?,'approved','Old','old reason','2026-01-01T00:00:00Z')", (item,))
    analysis.decide(item, "rejected", "New", "new reason")
    assert [e["reviewer"] for e in store.reviews()[item]["earlier"]] == ["Old"]


def test_only_real_items_can_be_decided():
    conflict = analysis.conflicts()[0]["id"]
    for item, status in (("x", "approved"), ("a|b", "approved"), ("conflict:a|b", "resolved"), (conflict, "approved"),
                         ("GDPR:Art. 6|GDPR:Art. 9", "approved"), ("ai:GDPR:Art. 33|EGYPT-PDPL:Art. 7", "approved")):
        with pytest.raises(ValueError):
            analysis.decide(item, status, "A", "reason")
    analysis.decide(conflict, "resolved", "Legal", "law wins")


def test_an_upload_cannot_take_a_built_in_name():
    data = make_pdf([["Article 1 X", "Firms must encrypt stored data."]])
    with pytest.raises(ValueError, match="built-in"):
        ingest.ingest(data, "x.pdf", "gdpr")
    ingest.ingest(data, "x.pdf", "GDPR-FULL")


def test_a_mention_of_an_article_is_not_a_heading():
    parts = ingest.split_clauses(["Article 9 Reports\nThe bank must report as said in\nArticle 7 of this Law within two days.\n"
                                  "المادة ٣ السجلات\nيجب الاحتفاظ بها وفقا لأحكام\nالمادة 7 من القانون."])
    assert [p["ref"] for p in parts] == ["Article 9", "المادة ٣"]


@pytest.mark.parametrize("line, ref", [
    ("المادة الأولى: التعريفات", "المادة الأولى"), ("المادة (الثانية)", "المادة (الثانية)"),
    ("المادة الحادية عشرة", "المادة الحادية عشرة"), ("مادة الخامسة والعشرون", "مادة الخامسة والعشرون"),
    ("المادة الثلاثون", "المادة الثلاثون")])
def test_article_numbers_in_arabic_words(line, ref):
    assert ingest.split_clauses([line])[0]["ref"] == ref


@pytest.mark.parametrize("text, duty", [
    ("تلتزم الشركة بحماية البيانات.", True), ("على المتحكم أن يحمي البيانات.", True),
    ("يتعين على البنك الإفصاح.", True), ("لا تجوز المشاركة.", True),
    ("على الرغم من أن البيانات عامة.", False), ("البيانات محفوظة في مصر.", False)])
def test_arabic_duty_words(text, duty):
    assert bool(ingest.OBLIGATION.search(text)) is duty


@pytest.mark.parametrize("text, facets", [
    ("يجب تشفير البيانات المخزنة.", ["crypto.rest"]),
    ("يجب تشفير البيانات أثناء النقل.", ["crypto.transit"]),
    ("على المتحكم إخطار أصحاب البيانات بأي خرق.", ["incident.notify_subject"]),
    ("تلتزم الشركة بإبلاغ المركز عن أي خرق خلال ٧٢ ساعة.", ["incident.notify_authority", "incident.72h"]),
    ("يجب إجراء اختبار اختراق كل سنة.", ["test.pentest"]),
    ("يجب عدم تشفير البيانات المخزنة.", []), ("لا تلتزم الشركة بتشفير البيانات المخزنة.", [])])
def test_arabic_requirements(text, facets):
    assert sorted(detect(text)) == sorted(facets)


@pytest.mark.parametrize("empty", ["none", "N/A", "n.a.", " - ", "TBD", "لا يوجد"])
def test_none_is_not_a_description_of_a_control(empty):
    model = {f: "described" for f in registry.FIELDS}
    assert registry.check(model) == []
    assert registry.check({**model, "injection_control": empty}) == ["no prompt injection control"]
    assert registry.check({**model, "injection_control": "None of the prompts reach a tool"}) == []


def test_gaps_name_the_control_that_should_close_them():
    gap = next(g for g in analysis.export()["gaps"] if g["citation"] == "PCI-DSS Req. 8.4.2")
    assert gap["control_ids"] == ["CTL-02"]


def advice(policy, **change):
    return {"policy": policy, "hostname": "web-portal-01", "recommendation": f"Improve <{policy}>",
            "because": ["MTTR missed"], "review_status": "DRAFT", **change}


def test_after_action_advice_is_shown_and_changes_no_policy(client):
    before = analysis.policies()
    inputs.receive(export(policy_recommendations=[
        advice("Incident response policy", review_status="SIGNED"), advice("Business continuity policy"),
        advice("A new name")]), "file")
    found = analysis.policy_advice()
    assert [a["review"] for a in found["POL-INCIDENT"]] == ["signed by the CISO"]
    assert [a["policy"] for a in found[""]] == ["Business continuity policy", "A new name"]
    assert analysis.policies() == before
    page = client.get("/policies").text
    assert "Improve &lt;Incident response policy&gt;" in page and "no policy here covers it" in page
    assert "draft, not signed" in page and "Subjects with no policy here" in client.get("/policies.md").text
    store.forget_risk_export()
    assert analysis.policy_advice() == {} and "Proposed after incidents" not in client.get("/policies").text


def test_a_file_without_advice_still_works(client):
    inputs.receive(export(), "file")
    assert analysis.policy_advice() == {}
    store.save_risk_export("file", json.loads(export()))  # saved before this field existed
    assert inputs.policy_recommendations() == [] and client.get("/policies").status_code == 200


def test_every_known_policy_name_points_to_a_real_policy():
    assert set(analysis.RISK_POLICY_NAMES.values()) <= {p["policy"]["id"] for p in analysis.policies()}
