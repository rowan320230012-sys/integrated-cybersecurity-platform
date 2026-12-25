"""Choosing a method through the API and the screens, with findings, containments and history."""
import re

import pytest

from grc.risk.app.ingestion.fixtures import load_finding, load_incident
from grc.risk.tests.test_methods import OTHERS, VALUES

CISO, HOOK = {"X-API-Key": "test-grc"}, {"X-API-Key": "test-webhook"}
FINDING = load_finding().model_dump(mode="json")
INCIDENT = load_incident().model_dump(mode="json")
RISK = {"asset_id": FINDING["asset_id"], "title": "Portal data leak", "description": "Synthetic",
        "stride": FINDING["stride"]}
NIST = {"likelihood_of_initiation_or_occurrence": "low", "likelihood_of_adverse_impact": "low",
        "impact": "high"}


@pytest.fixture
def risk(client):
    return "/api/v1/risks/" + client.post("/api/v1/risks", headers=CISO, json=RISK).json()["risk_id"]


def assess(client, risk, method, inputs):
    return client.post(f"{risk}/recalculate", headers=CISO, json={
        "method": method, "inputs": inputs, "rationale": "Synthetic"})


@pytest.mark.parametrize("method", OTHERS)
def test_full_story_with_every_method(client, risk, method):
    first = assess(client, risk, method, VALUES[method])
    assert first.status_code == 201 and first.json()["method"] == method
    client.post("/webhooks/finding", json=FINDING, headers=HOOK)
    client.post("/webhooks/incident", json=INCIDENT, headers=HOOK)
    client.post("/webhooks/finding", json=FINDING, headers=HOOK)  # a repeat adds nothing
    history = client.get(f"{risk}/history", headers=CISO).json()
    assert [row["method"] for row in history] == [method] * 3
    assert history[0]["inputs"] == VALUES[method]  # what the person chose is kept
    assert history[1]["result"]["adjustments"] and not first.json()["result"]["adjustments"]
    assert history[0]["result"]["residual"]["adjustments"]
    now = client.get(risk, headers=CISO).json()
    assert (now["method"], now["inherent_level"]) == (method, history[0]["inherent_level"])


def test_changing_the_method_keeps_the_evidence_and_the_history(client, risk):
    assess(client, risk, "nist_sp_800_30", NIST)
    client.post("/webhooks/finding", json=FINDING, headers=HOOK)
    row = assess(client, risk, "cramm", VALUES["cramm"]).json()
    assert row["inherent_level"] == "measure_of_risk_7" and row["result"]["adjustments"]
    methods = [r["method"] for r in client.get(f"{risk}/history", headers=CISO).json()]
    assert methods == ["cramm", "nist_sp_800_30", "nist_sp_800_30"]


@pytest.mark.parametrize("method, inputs", [
    ("cramm", NIST), ("nist_sp_800_30", VALUES["cramm"]), ("fair", VALUES["cramm"]),
    ("cramm", {**VALUES["cramm"], "asset_value": True}),
    ("cramm", {**VALUES["cramm"], "level": 1}),
    ("mehari", {**VALUES["mehari"], "palliation": 3}),
    ("ebios_rm", {**VALUES["ebios_rm"], "risk_origin": " "}),
    ("ebios_rm", {**VALUES["ebios_rm"], "attack_path": "a\x00b"})])
def test_inputs_of_another_method_are_refused(client, risk, method, inputs):
    assert assess(client, risk, method, inputs).status_code == 422
    assert client.get(f"{risk}/history", headers=CISO).json() == []


@pytest.fixture
def browser(client):
    client.post("/ui/login", data={"key": "test-grc"})
    return client


@pytest.mark.parametrize("method", OTHERS)
def test_every_form_works(browser, risk, method):
    page = f"/ui/risks/{risk.rsplit('/', 1)[1]}"
    form = {**{name: str(value) for name, value in VALUES[method].items()}, "rationale": "Why"}
    shown = browser.get(f"{page}/assess/{method}").text.split("<main>")[1]
    names = set(re.findall(r'name="(\w+)"', shown))
    assert names == set(form)
    saved = browser.post(f"{page}/assess/{method}", data=form)
    assert saved.status_code == 200 and saved.url.path == page
    [row] = browser.get(f"{risk}/history", headers=CISO).json()
    assert row["inputs"] == VALUES[method] and row["rationale"] == "Why"
    again = browser.get(f"{page}/assess/{method}").text  # filled in from the last assessment
    assert again.count(" selected") == sum(
        1 for name in VALUES[method] if f'<select name="{name}"' in again)


def test_form_mistakes_are_shown(browser, risk):
    page = f"/ui/risks/{risk.rsplit('/', 1)[1]}/assess"
    reply = browser.post(f"{page}/cramm", data={"asset_value": "99", "rationale": "Why"})
    assert reply.status_code == 422 and 'role="alert"' in reply.text
    assert browser.get(f"{page}/fair").status_code == 404
    assert browser.post(f"{page}/fair", data={}).status_code == 404


def test_before_and_now_never_mix_two_methods(browser, risk):
    assess(browser, risk, "nist_sp_800_30", NIST)
    assess(browser, risk, "cramm", VALUES["cramm"])
    top = browser.get(f"/ui/risks/{risk.rsplit('/', 1)[1]}").text.split("<h2>Assess</h2>")[0]
    assert re.findall(r'class="level (\w*)"', top) == ["measure_of_risk_6", "measure_of_risk_6"]


def test_a_containment_that_does_not_change_the_level_is_explained(browser, risk):
    assess(browser, risk, "ebios_rm", {**VALUES["ebios_rm"], "severity": "G3"})
    browser.post("/webhooks/finding", json=FINDING, headers=HOOK)
    browser.post("/webhooks/incident", json=INCIDENT, headers=HOOK)
    page = browser.get(f"/ui/risks/{risk.rsplit('/', 1)[1]}").text
    assert "the level stays the same in this method" in page
    assert "Likelihood: V4 set to V3 by 1 containment(s)" in page.replace("\n", " ")


def test_register_groups_risks_by_method(browser):
    made = {}
    for title, method, inputs in [
            ("A", "cramm", {**VALUES["cramm"], "asset_value": 1}),
            ("B", "nist_sp_800_30", NIST), ("C", "cramm", VALUES["cramm"]), ("D", None, None)]:
        made[title] = browser.post("/api/v1/risks", headers=CISO,
                                   json={**RISK, "title": f"Risk {title}"}).json()["risk_id"]
        if method:
            assess(browser, f"/api/v1/risks/{made[title]}", method, inputs)
    assert re.findall(r">Risk (\w)</a>", browser.get("/ui/risks").text) == ["B", "C", "A", "D"]


def test_threat_page_links_to_the_register(browser):
    page = browser.get("/ui/threats").text
    link = re.search(r'href="(/ui/risks/new\?[^"]*stride=denial_of_service[^"]*)"', page)[1]
    form = browser.get(link.replace("&amp;", "&")).text
    assert "Single point of failure: dc-01" in form and 'value="denial_of_service" selected' in form
    browser.post("/webhooks/finding", json=FINDING, headers=HOOK)
    browser.post("/ui/risks/new", data=RISK)
    page = browser.get("/ui/threats").text
    assert "1 verified finding<" in page and RISK["title"] in page
    attack = browser.get('/ui/risks/new?title="><script>alert(1)</script>').text
    assert "<script>" not in attack
