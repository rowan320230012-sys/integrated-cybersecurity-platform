from pathlib import Path

import pytest

from grc.compliance import ingest, mapping, store
from grc.compliance.facets import FACETS
from grc.compliance.samples.make_sample_pdf import LINES, make_pdf

SAMPLE = (Path(__file__).parents[1] / "samples" / "fictional_circular.pdf").read_bytes()


def test_core_has_every_required_framework_with_citations():
    assert {"GDPR", "EGYPT-PDPL", "PCI-DSS", "ISO27001", "ISO42001", "NIST-800-53", "NIST-800-30"} <= set(store.frameworks())
    for c in store.clauses():
        assert c["ref"] and c["verification"] and c["text"]
        assert set(c["facets"]) <= set(FACETS)


def test_search_finds_cited_clauses_and_survives_odd_input():
    assert any(c["ref"] == "Art. 7" for c in store.search("breach"))
    assert store.search('") OR (*') == [] or isinstance(store.search('") OR (*'), list)


def test_unseen_pdf_gives_cited_obligations():
    result = ingest.ingest(SAMPLE, "circular.pdf", "TEST-CIRC")
    assert result == {"doc_id": result["doc_id"], "clauses": 5, "obligations": 5, "unrecognised": 1}
    clauses = store.clauses(framework="TEST-CIRC")
    assert clauses[0]["ref"] == "Article 1, p. 1" and clauses[-1]["ref"] == "Article 5, p. 2"
    assert store.search("complaint")[0]["framework"] == "TEST-CIRC"


def test_uploaded_document_is_mapped_with_evidence_from_its_own_words():
    ingest.ingest(SAMPLE, "circular.pdf", "TEST-CIRC")
    items = mapping.mappings("TEST-CIRC", "PCI-DSS")
    assert items
    for item in items:
        assert item["rationale"] and item["evidence_a"][0] in item["a"]["text"]
    assert any(c["framework"] == "TEST-CIRC" and c["needs_review"] for c in mapping.framework_specific())


@pytest.mark.parametrize("data", [b"hello", b"%PDF-1.4 broken", make_pdf([["just a story with no rules"]])])
def test_bad_uploads_are_refused(data):
    with pytest.raises(ValueError):
        ingest.ingest(data, "x.pdf", "X")


def test_same_file_twice_is_refused():
    ingest.ingest(SAMPLE, "a.pdf", "TEST-CIRC")
    with pytest.raises(ValueError):
        ingest.ingest(SAMPLE, "a.pdf", "TEST-CIRC")


def test_arabic_article_headings_and_obligations():
    parts = ingest.split_clauses(["المادة ٧ الإبلاغ\nيلتزم المتحكم بإبلاغ المركز عن أي خرق خلال 72 ساعة."])
    assert parts[0]["ref"] == "المادة ٧"
    assert ingest.OBLIGATION.search(" ".join(parts[0]["lines"]))
