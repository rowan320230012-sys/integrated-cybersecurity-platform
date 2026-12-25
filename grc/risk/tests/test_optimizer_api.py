"""M11-02 through the API and the screens: estimates, budgets, links, history, roles."""
import re
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from grc.risk.app.db.models import Optimization, Safeguard
from grc.risk.app.domain import treatment_effect
from grc.risk.app.domain.methodologies import METHODS, level_order
from grc.risk.app.ingestion.fixtures import load_finding, load_incident

CISO = {"X-API-Key": "test-grc"}
HOOK = {"X-API-Key": "test-webhook"}
FINDING = load_finding().model_dump(mode="json")
INCIDENT = load_incident().model_dump(mode="json")
CRAMM = {"asset_value": 8, "threat": "high", "vulnerability": "high"}
NIST = {"likelihood_of_initiation_or_occurrence": "moderate",
        "likelihood_of_adverse_impact": "low", "impact": "high"}
MEHARI = {"cause": "voluntary_action", "criterion": "availability",
          "impact_can_be_limited": "yes", "natural_exposure": 4, "intrinsic_impact": 4,
          "dissuasion": 1, "prevention": 1, "confinement": 1, "palliation": 1}


def assess(client, risk_id, method, inputs):
    reply = client.post(f"/api/v1/risks/{risk_id}/recalculate", headers=CISO, json={
        "method": method, "rationale": "Synthetic", "inputs": inputs})
    assert reply.status_code in (200, 201), reply.text


def new_risk(client, title, method="cramm", inputs=CRAMM, stride=None):
    risk_id = client.post("/api/v1/risks", headers=CISO, json={
        "asset_id": FINDING["asset_id"], "title": title, "description": "Synthetic",
        "stride": stride}).json()["risk_id"]
    assess(client, risk_id, method, inputs)
    return risk_id


def add(client, name, cost, effects, method="cramm", headers=CISO, **change):
    return client.post("/api/v1/safeguards", headers=headers, json={
        "method": method, "strategy": "mitigate", "name": name, "cost": cost,
        "basis": "Synthetic estimate",
        "effects": [{"risk_id": risk, "changes": values} for risk, values in effects.items()],
        **change})


def optimize(client, budget, method="cramm", headers=CISO):
    return client.post("/api/v1/treatments/optimize", headers=headers,
                       json={"method": method, "budget": budget})


def chosen(run):
    return {s["name"] for s in run["result"]["safeguards"] if s["chosen"]}


def reasons(run):
    return {s["name"]: s["reason"] for s in run["result"]["safeguards"]}


@pytest.fixture
def risks(client):
    return new_risk(client, "Portal"), new_risk(client, "Mail")


def cramm(threat, vulnerability):
    return int(METHODS["cramm"].residual_level(METHODS["cramm"].Inputs(
        asset_value=8, threat=threat, vulnerability=vulnerability))[-1])


def test_estimate_comes_from_the_method_table(client, risks):
    row = add(client, "WAF", 10, {risks[0]: {"vulnerability": "low"}})
    assert row.status_code == 201
    [effect] = row.json()["effects"]
    assert effect["before"] == f"measure_of_risk_{cramm('high', 'high')}"
    assert effect["after"] == f"measure_of_risk_{cramm('high', 'low')}"
    assert row.json()["reduction"] == cramm("high", "high") - cramm("high", "low") > 0


def test_budgets_choose_different_plans(client, risks):
    add(client, "Small", 10, {risks[0]: {"vulnerability": "low"}})
    add(client, "Big", 100, {risks[0]: {"vulnerability": "low", "threat": "very_low"},
                             risks[1]: {"vulnerability": "low", "threat": "very_low"}})
    none, small, almost, big = (optimize(client, b).json() for b in (0, 10, 99, 100))
    assert chosen(none) == set() and none["total_cost"] == none["total_reduction"] == 0
    assert chosen(small) == chosen(almost) == {"Small"}
    assert reasons(almost)["Big"] == "Over budget: it costs 100, and the budget is 99."
    assert almost["result"]["next_step"]["budget"] == 100
    assert chosen(big) == {"Big"} and big["result"]["next_step"] is None
    for run in (none, small, almost, big):
        assert run["total_cost"] + run["result"]["remaining_budget"] == run["budget"]
    advice = {r["title"]: r for r in small["result"]["risks"]}
    assert advice["Portal"]["recommendation"] == "Mitigate: Small."
    assert "No safeguard for this risk" in advice["Mail"]["recommendation"]


def test_requires_and_excludes(client, risks):
    base = add(client, "Logging", 30, {risks[1]: {"threat": "high"}}).json()["safeguard_id"]
    add(client, "Monitoring", 20, {risks[0]: {"threat": "very_low"}}, requires=[base])
    alone = optimize(client, 49).json()
    assert chosen(alone) == set()
    assert "costs 50 together with what it requires (Logging)" in reasons(alone)["Monitoring"]
    both = optimize(client, 50).json()
    assert chosen(both) == {"Logging", "Monitoring"}
    assert "Required by: Monitoring." in reasons(both)["Logging"]
    other = add(client, "Insurance", 5, {risks[1]: {"threat": "very_low"}}, strategy="transfer",
                excludes=[base])
    assert other.status_code == 201
    run = optimize(client, 1000).json()
    assert not {"Logging", "Insurance"} <= chosen(run)
    client.post(f"/api/v1/safeguards/{base}/retire", headers=CISO)
    run = optimize(client, 1000).json()
    assert chosen(run) == {"Insurance"} and "not available" in reasons(run)["Monitoring"]


def test_evidence_counts_but_the_real_level_does_not_change(client):
    risk = new_risk(client, "Portal", "nist_sp_800_30", NIST, FINDING["stride"])
    client.post("/webhooks/finding", json=FINDING, headers=HOOK)
    before = client.get(f"/api/v1/risks/{risk}", headers=CISO).json()
    assert before["residual_level"] == "high"
    add(client, "Fix", 10, {risk: {"likelihood_of_adverse_impact": "very_low",
                                   "impact": "very_low"}}, "nist_sp_800_30")
    run = optimize(client, 10, "nist_sp_800_30").json()
    [advice] = run["result"]["risks"]
    assert advice["before"] == "high" and advice["after"] != "high"
    assert client.get(f"/api/v1/risks/{risk}", headers=CISO).json() == before
    assert client.get(f"/api/v1/risks/{risk}/treatments", headers=CISO).json() == []
    client.post("/webhooks/incident", json=INCIDENT, headers=HOOK)
    [later] = optimize(client, 0, "nist_sp_800_30").json()["result"]["risks"]
    assert later["before"] == "moderate"


def test_same_input_same_result(client, risks):
    for name, cost in (("A", 5), ("B", 5), ("C", 5)):
        add(client, name, cost, {risks[0]: {"vulnerability": "low"}})
    first, second = optimize(client, 5).json(), optimize(client, 5).json()
    assert first["result"] == second["result"] and len(chosen(first)) == 1


def test_methods_are_never_mixed(client, risks):
    nist = new_risk(client, "Other", "nist_sp_800_30", NIST)
    refused = add(client, "X", 1, {nist: {"threat": "low"}})
    assert refused.status_code == 422
    assert refused.json()["error"]["code"] == "NOT_ASSESSED_WITH_METHOD"
    assert len(optimize(client, 5).json()["result"]["risks"]) == 2
    assert optimize(client, 5, "ebios_rm").status_code == 409


def test_risk_that_moved_to_another_method_is_not_counted(client, risks):
    add(client, "WAF", 1, {risks[0]: {"vulnerability": "low"}})
    assess(client, risks[0], "nist_sp_800_30", NIST)
    run = optimize(client, 5).json()
    assert chosen(run) == set() and "1 of its estimates no longer fit" in reasons(run)["WAF"]
    [row] = client.get("/api/v1/safeguards", headers=CISO).json()
    assert row["effects"][0]["before"] is None and row["reduction"] == 0


def test_estimate_that_no_longer_fits_the_same_method(client):
    risk = new_risk(client, "Portal", "mehari", MEHARI)
    assert add(client, "Law", 1, {risk: {"dissuasion": 4}}, "mehari").status_code == 201
    assess(client, risk, "mehari", {**MEHARI, "cause": "accident"})
    run = optimize(client, 5, "mehari")
    assert run.status_code == 201 and "no longer fit" in reasons(run.json())["Law"]


@pytest.mark.parametrize("changes", [
    {}, {"unknown": "low"}, {"threat": "none"}, {"vulnerability": 1}, {"asset_value": "3"},
    {"asset_value": True}, {"asset_value": 1.5}, {"asset_value": 11}])
def test_bad_effects(client, risks, changes):
    assert add(client, "X", 1, {risks[0]: changes}).status_code == 422


@pytest.mark.parametrize("change", [
    {"cost": -1}, {"cost": 1.5}, {"cost": "5"}, {"cost": 10_000_001}, {"strategy": "accept"},
    {"name": ""}, {"basis": " "}, {"effects": []}, {"extra": 1}, {"requires": [str(uuid4())]},
    {"excludes": [str(uuid4())]}, {"method": "other"}])
def test_bad_safeguards(client, risks, change):
    values = {"name": "X", "cost": 1, "effects": {risks[0]: {"threat": "low"}}}
    body = {"method": "cramm", "strategy": "mitigate", "name": "X", "cost": 1, "basis": "S",
            "effects": [{"risk_id": risks[0], "changes": {"threat": "low"}}], **change}
    assert add(client, **values).status_code == 201
    assert client.post("/api/v1/safeguards", headers=CISO, json=body).status_code == 422


def test_other_refusals(client, risks):
    effect = {"risk_id": risks[0], "changes": {"threat": "low"}}
    first = add(client, "A", 1, {risks[0]: {"threat": "low"}}).json()["safeguard_id"]
    twice = {"method": "cramm", "strategy": "mitigate", "name": "X", "cost": 1, "basis": "S",
             "effects": [effect, effect]}
    assert client.post("/api/v1/safeguards", headers=CISO, json=twice).json()["error"][
        "code"] == "SAME_RISK_TWICE"
    assert add(client, "X", 1, {risks[0]: {"threat": "low"}}, requires=[first],
               excludes=[first]).status_code == 422
    assert add(client, "X", 1, {str(uuid4()): {"threat": "low"}}).status_code == 422
    for number in range(4):
        assert add(client, f"B{number}", 1, {risks[0]: {"threat": "low"}}).status_code == 201
    assert add(client, "X", 1, {risks[0]: {"threat": "low"}}).status_code == 409


@pytest.mark.parametrize("budget", [-1, 1.5, "5", None, True, 1_000_000_001])
def test_bad_budget(client, risks, budget):
    assert optimize(client, budget).status_code == 422


def test_history_and_audit(client, risks):
    one = add(client, "WAF", 5, {risks[0]: {"vulnerability": "low"}}).json()["safeguard_id"]
    run = optimize(client, 5).json()
    path = f"/api/v1/safeguards/{one}/retire"
    assert client.post(path, headers=CISO).json()["retired"] is True
    assert client.post(path, headers=CISO).status_code == 409
    assert client.post(f"/api/v1/safeguards/{uuid4()}/retire", headers=CISO).status_code == 404
    assert client.get("/api/v1/safeguards", headers=CISO).json() == []
    assert len(client.get("/api/v1/safeguards?include_retired=true", headers=CISO).json()) == 1
    assert client.get(f"/api/v1/optimizations/{run['optimization_id']}",
                      headers=CISO).json() == run
    assert client.get(f"/api/v1/optimizations/{uuid4()}", headers=CISO).status_code == 404
    assert client.get("/api/v1/optimizations", headers=CISO).json() == [run]
    with client.app.state.engine.connect() as connection:
        actions = set(connection.execute(text("SELECT action FROM audit_log")).scalars())
    assert {"safeguard.create", "safeguard.retire", "treatment.optimize"} <= actions


def test_the_database_refuses_a_plan_over_the_budget(client):
    with Session(client.app.state.engine) as session:
        session.add(Optimization(method="cramm", budget=5, total_cost=6, total_reduction=1,
                                 result={}, role="ciso"))
        with pytest.raises(IntegrityError):
            session.flush()


@pytest.mark.parametrize("change", ["update", "delete"])
def test_rows_are_history(client, risks, change):
    add(client, "WAF", 5, {risks[0]: {"vulnerability": "low"}})
    optimize(client, 5)
    for table in (Safeguard, Optimization):
        with Session(client.app.state.engine) as session:
            row = session.query(table).first()
            if change == "delete":
                session.delete(row)
            else:
                row.method = "mehari"
            with pytest.raises(Exception, match="(?i)append|history|never|change"):
                session.flush()


@pytest.mark.parametrize("key", [None, "wrong", "test-red", "test-blue", "test-webhook"])
def test_roles(client, key):
    headers = {"X-API-Key": key} if key else {}
    for reply in (optimize(client, 5, headers=headers), add(client, "X", 1, {}, headers=headers),
                  client.get("/api/v1/safeguards", headers=headers),
                  client.get("/api/v1/optimizations", headers=headers)):
        assert reply.status_code in (401, 403)


@pytest.mark.parametrize("method", sorted(METHODS))
def test_every_input_of_every_method_has_a_right_direction(method):
    """A better value of one input never gives a higher level, whatever the other inputs are."""
    module, order = METHODS[method], level_order(method)
    fields = treatment_effect.fields(method)
    fixed = {name: "text" for name, field in module.Inputs.model_fields.items()
             if name not in fields}
    fixed |= {"cause": "voluntary_action", "criterion": "availability",
              "impact_can_be_limited": "yes"} if method == "mehari" else {}
    fixed |= {"container": "technical"} if method == "octave_allegro" else {}
    for field, higher_is_better in fields.items():
        for place in range(3):
            others = {name: treatment_effect.values(method, name)[place]
                      for name in fields if name != field}
            found = [order.index(module.residual_level(module.Inputs.model_validate(
                {**fixed, **others, field: value})))
                for value in treatment_effect.values(method, field)]
            assert found == sorted(found, reverse=higher_is_better), (field, others)


def test_screens(client, risks):
    client.post("/ui/login", data={"key": "test-grc"})
    assert "Portal" in client.get("/ui/safeguards/new/cramm").text
    form = {"name": "WAF & filter", "strategy": "mitigate", "cost": "25", "basis": "Synthetic",
            f"{risks[0]}.vulnerability": "low", f"{risks[0]}.asset_value": "3",
            f"{risks[1]}.threat": ""}
    page = client.post("/ui/safeguards/new/cramm", data=form)
    assert page.url.path == "/ui/optimizer" and "WAF &amp; filter" in page.text
    [first] = client.get("/api/v1/safeguards", headers=CISO).json()
    assert first["effects"][0]["changes"] == {"vulnerability": "low", "asset_value": 3}
    page = client.post("/ui/safeguards/new/cramm", data={
        **form, "name": "Second", f"link.{first['safeguard_id']}": "excludes"})
    assert "Not together with" in page.text
    page = client.post("/ui/optimizer", data={"method": "cramm", "budget": "25"})
    assert re.search("Best plan for a budget of 25", page.text) and "Ask the CISO" in page.text
    link = re.search(r'href="(/ui/risks/[^"]*/treat/mitigate\?[^"]*)"', page.text)[1]
    treat = client.get(link.replace("&amp;", "&")).text
    assert 'value="25"' in treat and "&amp; filter" in treat
    page = client.post(f"/ui/safeguards/{first['safeguard_id']}/retire")
    assert "(retired)" in page.text


@pytest.mark.parametrize(("path", "data"), [
    ("/ui/optimizer", {"method": "cramm", "budget": "x"}),
    ("/ui/optimizer", {"method": "cramm", "budget": "-5"}),
    ("/ui/optimizer", {"method": "mehari", "budget": "5"}),
    ("/ui/safeguards/new/cramm", {"name": "Kept name", "cost": "5"}),
    ("/ui/safeguards/new/cramm", {"name": "Kept name", "cost": "5", "bad.threat": "low"})])
def test_screen_errors(client, risks, path, data):
    client.post("/ui/login", data={"key": "test-grc"})
    page = client.post(path, data=data)
    assert page.status_code == 422 and 'role="alert"' in page.text
    assert "name" not in data or "Kept name" in page.text
    assert client.get("/ui/safeguards/new/unknown").status_code == 404


WHO = {"responsible": "IT lead (synthetic)", "due_date": "2999-01-01"}


def start(client, run, headers=CISO, **change):
    return client.post(f"/api/v1/optimizations/{run['optimization_id']}/treatments",
                       headers=headers, json={**WHO, **change})


def treatments_of(client, risk_id):
    return client.get(f"/api/v1/risks/{risk_id}/treatments", headers=CISO).json()


@pytest.fixture
def shared_plan(client, risks):
    """One safeguard that helps both risks, and one insurance."""
    add(client, "Separation", 7, {risks[0]: {"threat": "low"}, risks[1]: {"threat": "low"}})
    add(client, "Insurance", 1, {risks[0]: {"vulnerability": "low"}}, strategy="transfer")
    run = optimize(client, 10).json()
    assert chosen(run) == {"Separation", "Insurance"}
    return run


def test_a_plan_starts_as_treatments_and_its_cost_counts_once(client, risks, shared_plan):
    levels = [client.get(f"/api/v1/risks/{r}", headers=CISO).json()["residual_level"] for r in risks]
    reply = start(client, shared_plan)
    assert reply.status_code == 201, reply.text
    rows = reply.json()
    assert {(r["risk_id"], r["strategy"], r["state"]) for r in rows} == {
        (r, "mitigate", "PLANNED") for r in risks}  # the insurance needs its own form
    assert sum(r["plan"]["cost"] for r in rows) == 7
    assert {r["plan"]["optimization_id"] for r in rows} == {shared_plan["optimization_id"]}
    assert levels == [client.get(f"/api/v1/risks/{r}", headers=CISO).json()["residual_level"]
                      for r in risks]
    again = start(client, shared_plan)
    assert (again.status_code, again.json()["error"]["code"]) == (409, "ALREADY_STARTED")
    assert [len(treatments_of(client, r)) for r in risks] == [1, 1]
    log = client.get("/api/v1/audit-log", headers={"X-API-Key": "test-admin"}).json()
    assert [e["action"] for e in log].count("treatment.start_plan") == 1


def test_a_treatment_that_already_exists_is_not_doubled(client, risks, shared_plan):
    old = client.post(f"/api/v1/risks/{risks[0]}/treatments", headers=CISO, json={
        "strategy": "mitigate", "safeguard": "Separation", "cost": 7, **WHO}).json()
    rows = start(client, shared_plan).json()
    assert [(r["risk_id"], r["plan"]["cost"]) for r in rows] == [(risks[1], 0)]
    client.post(f"/api/v1/treatments/{old['treatment_id']}/status", headers=CISO,
                json={"status": "CANCELLED"})
    assert [r["risk_id"] for r in start(client, shared_plan).json()] == [risks[0]]


def test_an_old_plan_is_refused_and_starts_nothing(client, risks, shared_plan):
    assess(client, risks[1], "cramm", {**CRAMM, "asset_value": 2})
    reply = start(client, shared_plan)
    assert (reply.status_code, reply.json()["error"]["code"]) == (409, "OUTDATED")
    assert treatments_of(client, risks[0]) == []


def test_a_plan_with_a_retired_safeguard_is_refused(client, shared_plan):
    one = shared_plan["result"]["safeguards"][0]["safeguard_id"]
    client.post(f"/api/v1/safeguards/{one}/retire", headers=CISO)
    assert start(client, shared_plan).json()["error"]["code"] == "OUTDATED"


def test_wrong_starts_are_refused(client, risks, shared_plan):
    assert start(client, shared_plan, due_date="2020-01-01").status_code == 422
    assert start(client, shared_plan, responsible=" ").status_code == 422
    assert start(client, shared_plan, strategy="accept").status_code == 422
    assert start(client, {"optimization_id": uuid4()}).status_code == 404
    assert start(client, shared_plan, headers={"X-API-Key": "test-red"}).status_code == 403
    nothing = start(client, optimize(client, 0).json())
    assert nothing.json()["error"]["code"] == "NOTHING_TO_START"
    assert treatments_of(client, risks[0]) == []


def test_starting_a_plan_on_the_screen(client, risks, shared_plan):
    client.post("/ui/login", data={"key": "test-grc"})
    page = f"/ui/optimizer/{shared_plan['optimization_id']}"
    assert "Start this plan" in client.get(page).text
    bad = client.post(f"{page}/start", data={**WHO, "due_date": "2020-01-01"})
    assert bad.status_code == 422 and "Start this plan" in bad.text
    done = client.post(f"{page}/start", data=WHO).text
    assert "Started from this plan" in done and "Start this plan" not in done
    assert "Start: Insurance" in done and "Start: Separation" not in done  # no second one by hand
    assert "From this optimizer plan" in client.get(f"/ui/risks/{risks[1]}").text
