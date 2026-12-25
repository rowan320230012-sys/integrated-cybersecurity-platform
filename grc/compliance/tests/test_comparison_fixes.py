"""Four wrong comparison results found in review: licences, negation, stricter limits, records."""
import pytest

from grc.compliance import analysis, ingest, mapping, store
from grc.compliance.facets import detect
from grc.compliance.samples.make_sample_pdf import make_pdf


def upload(name, *lines):
    return ingest.ingest(make_pdf([list(lines)]), f"{name}.pdf", name)


def still_missing(a, b):
    out = {}
    for row in analysis.beyond(a, b):
        out[row["clause"]["ref"].split(",")[0]] = row["missing"]
    return out


# 1. GDPR and Egypt PDPL are close, not the same
def test_gdpr_does_not_cover_the_egyptian_licence_or_deadline():
    missing = still_missing("GDPR", "EGYPT-PDPL")
    assert "licence" in missing["Art. 12"] and "licence" in missing["Art. 14"]
    assert "three working days" in missing["Art. 7"] and "72" not in missing["Art. 7"]


@pytest.mark.parametrize("gdpr, pdpl", [("Art. 9", "Art. 12"), ("Art. 44", "Art. 14")])
def test_licence_makes_the_clauses_overlap_and_not_equal(gdpr, pdpl):
    item = mapping.compare(store.clause(f"GDPR:{gdpr}"), store.clause(f"EGYPT-PDPL:{pdpl}"))
    assert item["relation"] == "Overlapping"
    assert f"Only EGYPT-PDPL {pdpl} also requires: hold a licence" in item["rationale"]


def test_every_requirement_in_use_has_a_company_control():
    covered = {f for c in analysis.controls() for f in c["covers"]}
    assert {f for c in store.clauses() for f in c["facets"]} | {"data.retain"} <= covered


# 2. Negation
@pytest.mark.parametrize("sentence", [
    "The bank shall not retain audit logs.",
    "Audit logs must not be retained.",
    "Retention of audit logs is prohibited.",
    "No firm shall retain audit logs.",
    "The bank shall not be required to encrypt its database.",
    "Firms are not required to run a penetration test.",
    "The firm must not delete customer data.",
    "لا يجوز حذف البيانات",
])
def test_a_negated_duty_is_not_a_duty(sentence):
    assert detect(sentence) == []


@pytest.mark.parametrize("sentence, facet", [
    ("Staff must not log in without multi-factor authentication.", "access.mfa"),
    ("Card numbers must not be stored without encryption.", "crypto.rest"),
    ("Card numbers must not be stored unencrypted in a database.", "crypto.rest"),
    ("Personal data may not be processed unless the person gives consent.", "data.lawful_basis"),
    ("Personal data must not be transferred outside the country.", "data.transfer"),
    ("Audit logs must be retained for one year and must not be altered.", "log.retain"),
    ("Firms must not share passwords, and audit logs must be retained.", "log.retain"),
    ("Firms must not only record events but also retain audit logs.", "log.retain"),
    ("Firms must not fail to retain audit logs.", "log.retain"),
    ("Data that is not needed must be deleted.", "data.delete"),
    ("Firms must not disclose card data, must encrypt stored card data.", "crypto.rest"),
    ("The firm shall not later than 24 hours after a breach notify the authority.", "incident.notify_authority"),
    ("لا يجوز معالجة البيانات إلا بعد موافقة صاحبها", "data.lawful_basis"),
])
def test_a_real_duty_with_a_not_in_it_is_kept(sentence, facet):
    assert facet in detect(sentence)


def test_a_negated_sentence_is_left_to_a_person():
    result = upload("NEG", "Article 1 Logs", "The bank shall retain audit logs.",
                    "The bank shall not be required to encrypt its database.")
    assert result["unrecognised"] == 1
    assert {(g["facet"], g["state"]) for g in analysis.gaps("NEG")} == {
        ("log.retain", "partial"), ("", "needs review")}


# 3. Stricter time limits
def test_a_shorter_breach_deadline_is_still_missing():
    upload("BANK", "Article 1 Reporting",
           "The bank shall notify the central bank of any security breach within 2 hours.")
    assert "BANK states 2 hours; GDPR states 72 hours" in still_missing("GDPR", "BANK")["Article 1"]
    assert "Art. 33" not in still_missing("BANK", "GDPR")  # 2 hours already meets 72


def test_a_longer_log_period_is_still_missing():
    upload("LOGS", "Article 1 Logs", "Firms must retain audit logs for at least five years.")
    assert "five years" in still_missing("PCI-DSS", "LOGS")["Article 1"]
    assert "Req. 10.5.1" not in still_missing("LOGS", "PCI-DSS")


def test_the_same_period_in_other_words_is_not_a_difference():
    upload("YEAR", "Article 1 Logs", "Firms must retain audit logs for one year.")
    assert still_missing("PCI-DSS", "YEAR") == {}


# 4. The SRS example of E03-01
def test_financial_record_retention_conflicts_with_erasure():
    before = len(analysis.conflicts())
    upload("FIN", "Article 2 Records",
           "The bank shall retain financial transaction records for ten years.")
    found = [c for c in analysis.conflicts() if c["keep"]["framework"] == "FIN"]
    assert {c["erase"]["framework"] for c in found} == {"GDPR", "EGYPT-PDPL"}
    assert len(analysis.conflicts()) == before + len(found)
    assert all("ten years" in c["keep_text"][0] and "records to be kept" in c["why"]
               and c["review"]["status"] == "open" for c in found)


@pytest.mark.parametrize("sentence", [
    "The controller must keep a record of its processing activities.",
    "Records of customers must be kept no longer than two years.",
    "Firms must retain audit logs for five years.",
])
def test_other_record_rules_are_not_statutory_retention(sentence):
    assert "data.retain" not in detect(sentence)
