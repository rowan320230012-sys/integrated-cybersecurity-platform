import pytest

from grc.compliance import analysis, inputs, llm, mapping, registry, store
from grc.compliance.samples.make_sample_pdf import make_pdf


def fake(clause_id, ref, framework, scope, facets):
    return {"id": clause_id, "ref": ref, "framework": framework, "scope": scope, "facets": facets,
            "statements": [{"text": f"text about {f}", "facets": [f]} for f in facets]}


def test_relationship_rules():
    a = fake("a", "1", "A", "x", ["crypto.rest"])
    assert mapping.compare(a, fake("b", "2", "B", "x", ["crypto.rest"]))["relation"] == "Equivalent"
    assert mapping.compare(a, fake("b", "2", "B", "y", ["crypto.rest"]))["relation"] == "Overlapping"
    assert mapping.compare(a, fake("b", "2", "B", "x", ["crypto.rest", "log.record"]))["relation"] == "Overlapping"
    two = fake("c", "3", "A", "x", ["crypto.rest", "access.mfa"])
    assert mapping.compare(two, fake("b", "2", "B", "x", ["crypto.rest", "log.record"]))["relation"] == "Partially Overlapping"
    assert mapping.compare(a, fake("b", "2", "B", "x", ["log.record"])) is None


def test_mapping_is_many_to_many_and_explained():
    items = mapping.mappings("GDPR", "PCI-DSS")
    art32 = [m for m in items if m["a"]["ref"] == "Art. 32"]
    assert len(art32) >= 3
    for m in items:
        assert m["evidence_a"] and m["evidence_b"] and "Both require" in m["rationale"]


def test_review_needs_a_name_and_a_reason():
    item = mapping.mappings("GDPR", "EGYPT-PDPL")[0]["id"]
    with pytest.raises(ValueError):
        store.review(item, "approved", "", "")
    store.review(item, "approved", "A. Student", "same duty")
    assert next(m for m in mapping.mappings("GDPR", "EGYPT-PDPL") if m["id"] == item)["review"]["status"] == "approved"


def test_gaps_and_a_versus_b():
    assert any(g["facet"] == "access.mfa" and g["state"] == "partial" for g in analysis.gaps("PCI-DSS"))
    assert any("three" in r["clause"]["text"] for r in analysis.beyond("ISO42001", "EGYPT-PDPL"))


def test_drift_from_verified_findings():
    states = analysis.control_states()
    assert states["CTL-11"] == "drifted"           # SQL injection
    assert states["CTL-01"] == "drifted"           # reading another customer's data
    assert states["CTL-14"] == "missing"           # a missing control stays missing
    assert len(inputs.findings()) == 4 and all(f["verified"] for f in inputs.findings())


def test_three_tiers_are_linked():
    for p in analysis.policies():
        assert p["standard"]["parent"] == p["policy"]["id"]
        assert p["procedure"]["parent"] == p["standard"]["id"]
        ids = [r["id"] for r in p["standard"]["requirements"]]
        assert [s["implements"] for s in p["procedure"]["steps"]] == ids
        assert all(r["citations"] for r in p["standard"]["requirements"])


def test_trace_reaches_from_clause_to_risk_item():
    trace = analysis.trace("CTL-11")
    assert trace["clauses"] and trace["documents"] and [r["risk_id"] for r in trace["risk_items"]] == ["mock-risk-1"]
    assert {e["type"] for e in trace["evidence"]} == {"Red finding", "Blue incident"}
    assert analysis.trace("nope") is None
    assert analysis.export()["gaps"]


def test_conflicts_show_both_citations():
    found = analysis.conflicts()
    assert {c["erase"]["framework"] for c in found} == {"GDPR", "EGYPT-PDPL"}
    assert all(c["keep_text"] and c["erase_text"] and c["review"]["status"] == "open" for c in found)


def test_ai_register_flags_missing_controls():
    models = {m["model_id"]: m for m in registry.models()}
    assert not models["AI-03"]["problems"] and len(models["AI-04"]["problems"]) == 4
    with pytest.raises(ValueError):
        registry.save({"model_id": ""})


class FakeModel:
    def __init__(self, reply):
        self.reply = reply

    def json(self, prompt):
        return self.reply


def test_ai_proposal_with_invented_quote_is_rejected():
    a, b = store.clause("GDPR:Art. 33"), store.clause("EGYPT-PDPL:Art. 7")
    good = {"relation": "Overlapping", "rationale": "Both set a seventy-two hour duty to tell the regulator.",
            "quote_a": a["statements"][0]["text"], "quote_b": b["statements"][0]["text"]}
    for bad in ({"quote_a": "a sentence that is not there at all"}, {"relation": "Same"}, {"rationale": "yes"}):
        with pytest.raises(ValueError):
            llm.propose_mapping(a["id"], b["id"], FakeModel({**good, **bad}))
    llm.propose_mapping(a["id"], b["id"], FakeModel(good))
    item = next(m for m in mapping.mappings("GDPR", "EGYPT-PDPL") if m["source"] == "AI proposal")
    assert item["review"]["status"] == "proposed"


def test_ask_withholds_unverified_answers():
    reply = {"answer": "24 hours", "citations": [{"id": "EGYPT-PDPL:Art. 7", "quote": "report within 24 hours of the breach"}]}
    result = llm.ask("breach report", FakeModel(reply))
    assert result["answer"] == "" and "withheld" in result["note"]
    assert llm.ask("breach report", None)["clauses"]
