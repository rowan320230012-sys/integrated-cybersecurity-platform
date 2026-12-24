from pathlib import Path

import pytest

from grc.compliance import analysis, ingest, mapping, store

SAMPLE = (Path(__file__).parents[1] / "samples" / "fictional_circular.pdf").read_bytes()


def approved(*pair):
    return [m["id"] for m in mapping.mappings(*pair) if m["review"]["status"] == "approved"]


def test_approval_survives_reverse_view_and_restart():
    ingest.ingest(SAMPLE, "c.pdf", "DEMO")
    item = mapping.mappings("DEMO", "PCI-DSS")[0]["id"]
    store.review(item, "approved", "A", "same duty")
    assert item in approved("PCI-DSS", "DEMO")
    store.init()  # what a restart does
    assert item in approved("DEMO", "PCI-DSS") and item in approved()


def test_removing_an_upload_removes_its_clauses_and_decisions():
    doc_id = ingest.ingest(SAMPLE, "c.pdf", "DEMO")["doc_id"]
    store.review(mapping.mappings("DEMO", "PCI-DSS")[0]["id"], "approved", "A", "ok")
    store.delete_document(doc_id)
    assert "DEMO" not in store.frameworks() and not store.reviews()
    assert not any(c["framework"] == "DEMO" for c in store.search("complaint"))
    ingest.ingest(SAMPLE, "c.pdf", "DEMO")  # the demo can be repeated
    with pytest.raises(ValueError):
        store.delete_document("core")


def test_incident_evidence_needs_the_same_technique():
    for control in analysis.controls():
        trace = analysis.trace(control["control_id"])
        if not any(e["type"] == "Red finding" for e in trace["evidence"]):
            assert not trace["evidence"]


def test_arabic_in_reverse_order_is_detected():
    assert ingest.scrambled_arabic("مكحتملا ىلع نم يف")
    assert not ingest.scrambled_arabic("يجب على المتحكم محو البيانات من النظام")
    assert not ingest.scrambled_arabic("plain English text")
    assert ingest.scrambled_arabic(".ساعة 72 خلال للبيانات خرق أي عن المركز بإبلاغ المتحكم يلتزم")


def test_different_time_limits_are_pointed_out():
    ingest.ingest(SAMPLE, "c.pdf", "DEMO")
    text = {m["b"]["ref"]: m["rationale"] for m in mapping.mappings("DEMO", "PCI-DSS")}
    assert "five years" in text["Req. 10.5.1"] and "12 months" in text["Req. 10.5.1"]
    gdpr = {m["b"]["ref"]: m["rationale"] for m in mapping.mappings("DEMO", "GDPR")}
    assert "24 hours" in gdpr["Art. 33"] and "72 hours" in gdpr["Art. 33"]
    same = mapping.compare(store.clause("GDPR:Art. 33"), store.clause("EGYPT-PDPL:Art. 7"))
    assert "time limits to report breaches" not in same["rationale"]
