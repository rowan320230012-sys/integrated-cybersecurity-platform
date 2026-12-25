"""M12 calculations, without a database: plans, sites, SLAs, breach clocks, response times, PDF."""
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from itertools import product

import pypdfium2
import pytest
from pydantic import ValidationError

from grc.risk.app.domain import aar, breach, recovery, sla
from grc.risk.app.domain.bia import RecoveryTimes
from grc.risk.app.domain.methodologies.common import load
from grc.risk.app.domain.report import Report, Section, to_pdf

TIMES = RecoveryTimes(mtd_minutes=60, rto_minutes=30, wrt_minutes=15, rpo_minutes=5)
TODAY = date(2026, 12, 24)
STEPS = [{"name": "Start standby", "phase": "restore", "minutes": 25, "responsible": "Ops"},
         {"name": "Check data", "phase": "resume", "minutes": 10, "responsible": "Finance"}]
PLAN = {"owner": "Ops lead", "steps": STEPS, "backup_interval_minutes": 5,
        "documents": list(recovery.RULES["documents"]),
        "last_test": {"tested_on": TODAY, "passed": True, "restore_minutes": 28,
                      "resume_minutes": 12}}


def check(slower=None, today=TODAY, **changes):
    plan = recovery.Plan.model_validate({**PLAN, **changes})
    result = recovery.check_plan(plan, TIMES, slower or {}, today)
    return result.status, [c.id for c in result.checks if not c.passed]


def steps(restore, resume):
    return [{**STEPS[0], "minutes": restore}, {**STEPS[1], "minutes": resume}]


def test_a_complete_plan_is_valid():
    assert check() == ("VALID", [])


@pytest.mark.parametrize("change, failed", [
    ({"steps": steps(30, 15)}, []),  # exactly on both limits
    ({"steps": steps(31, 14)}, ["restore_within_rto"]),
    ({"steps": steps(29, 16)}, ["resume_within_wrt"]),
    ({"steps": steps(46, 15)}, ["restore_within_rto", "total_within_mtd"]),
    ({"steps": STEPS[1:]}, ["has_restore_step"]),
    ({"backup_interval_minutes": 6}, ["backup_within_rpo"]),
    ({"last_test": {**PLAN["last_test"], "restore_minutes": 49}}, ["tested_within_mtd"])])
def test_hard_rules_make_a_plan_invalid(change, failed):
    assert check(**change) == ("INVALID" if failed else "VALID", failed)


@pytest.mark.parametrize("change, failed", [
    ({"last_test": None}, "tested"),
    ({"last_test": {**PLAN["last_test"], "passed": False}}, "tested"),
    ({"today": TODAY + timedelta(days=366)}, "tested"),
    ({"documents": ["bia"]}, "documents"),
    ({"slower": {"db": 90}}, "dependencies")])
def test_advice_never_makes_a_plan_invalid(change, failed):
    assert check(**change) == ("VALID_WITH_GAPS", [failed])


def test_a_yearly_test_counts_on_day_365():
    assert check(today=TODAY + timedelta(days=365)) == ("VALID", [])


@pytest.mark.parametrize("change", [
    {"steps": []}, {"steps": [{**STEPS[0], "minutes": 0}]}, {"backup_interval_minutes": -1},
    {"steps": [{**STEPS[0], "minutes": "25"}]}, {"documents": ["unknown"]}, {"extra": 1}])
def test_wrong_plans_are_refused(change):
    with pytest.raises(ValidationError):
        recovery.Plan.model_validate({**PLAN, **change})


def site(kind, ready, loss, cost, provider="P"):
    return recovery.SiteOption(site_type=kind, provider=provider, ready_minutes=ready,
                               data_loss_minutes=loss, yearly_cost=cost)


def test_the_cheapest_site_that_fits_is_recommended():
    options = [site("cold", 10_000, 5, 1), site("warm", 45, 5, 50), site("hot", 10, 5, 80),
               site("mirrored", 0, 0, 500)]
    advice = recovery.recommend_site(TIMES, 100, options)
    assert advice.recommended == "warm"  # 45 + WRT 15 = 60, exactly the MTD
    assert [o.feasible for o in advice.options] == [False, True, True, False]
    assert "Too slow" in advice.options[0].reasons[0]
    assert "later than the RTO" in advice.options[1].reasons[1]
    assert "Over budget" in advice.options[3].reasons[0]


def test_no_feasible_site_says_why():
    advice = recovery.recommend_site(TIMES, 100, [site("hot", 10, 5, 300), site("cold", 46, 5, 1)])
    assert (advice.recommended, advice.text) == (
        None, "No feasible site. The cheapest one that is fast enough costs 300")
    advice = recovery.recommend_site(TIMES, 100, [site("hot", 10, 6, 1)])
    assert advice.text.startswith("No feasible site. None") and "Loses too much" in \
        advice.options[0].reasons[0]


def test_site_choice_equals_a_simple_search():
    for ready, loss, cost, budget in product((0, 45, 46), (5, 6), (10, 20), (9, 10, 20)):
        options = [site("hot", ready, loss, cost), site("shared", 45, 5, 15, "Q")]
        good = [o for o in options if o.ready_minutes + 15 <= 60 and o.data_loss_minutes <= 5
                and o.yearly_cost <= budget]
        advice = recovery.recommend_site(TIMES, budget, options)
        assert advice.recommended == (min(good, key=lambda o: o.yearly_cost).site_type
                                      if good else None)
        assert sum(o.chosen for o in advice.options) == bool(good)


def test_everything_needed_is_found_even_in_a_circle():
    assert recovery.needed_by([1], {1: [2], 2: [3], 3: [2], 4: [1]}) == {2, 3}


# --- SLA ---

TERMS = {"valid_from": "2026-01-01", "valid_until": "2026-12-31", "uptime_percent": "99.9",
         "uptime_period": "month", "resolution_minutes": 30, "breach_notice_minutes": 1440}


def gaps(personal=True, today=TODAY, **changes):
    terms = {k: v for k, v in {**TERMS, **changes}.items() if v is not None}
    return [g.id for g in sla.check_terms(sla.Terms.model_validate(terms),
                                          {"web": (TIMES, personal)}, today)]


@pytest.mark.parametrize("change, expected", [
    ({}, []),  # 99.9% of 30 days allows 43.2 min, below the MTD of 60
    ({"uptime_percent": "99.8"}, ["uptime_above_mtd"]),  # 86.4 min
    ({"uptime_period": "year"}, ["uptime_above_mtd"]),
    ({"resolution_minutes": 31}, ["resolution_above_rto"]),
    ({"uptime_percent": None, "uptime_period": None}, ["no_uptime"]),
    ({"resolution_minutes": None}, ["no_resolution"]),
    ({"breach_notice_minutes": None}, ["no_breach_notice"]),
    ({"breach_notice_minutes": None, "personal": False}, []),
    ({"today": date(2027, 1, 1)}, ["not_in_force"]),
    ({"today": date(2026, 12, 31)}, [])])
def test_sla_gaps(change, expected):
    assert gaps(**change) == expected


@pytest.mark.parametrize("change", [
    {"uptime_period": None}, {"uptime_percent": "100.1"}, {"uptime_percent": "0"},
    {"valid_until": "2025-12-31"}, {"resolution_minutes": 0}, {"uptime_period": "week"}])
def test_wrong_terms_are_refused(change):
    with pytest.raises(ValidationError):
        sla.Terms.model_validate({**TERMS, **change})


def test_measured_uptime_is_exact_at_the_limit():
    percent, start, end = Decimal("99.9"), date(2026, 11, 1), date(2026, 11, 10)
    exact = sla.measure(percent, start, end, 14)  # 10 days allow 14.4 min
    assert (exact.met, exact.allowed_minutes) == (True, "14.4")
    assert sla.measure(percent, start, end, 15).met is False
    assert sla.measure(None, start, end, 0) == sla.Measured(
        actual_percent="100", allowed_minutes=None, met=None)


CLEAR = """1. The service uptime shall be at least 99.9% in each calendar month.
2. For every hour below that level the vendor shall pay a service credit of 5% of the fee.
3. The vendor will restore the service within 30 minutes.
4. The vendor must report a data breach within 24 hours."""
VAGUE = """1. The vendor will use commercially reasonable
efforts to keep high availability.
2. Service credits may be offered at the vendor's sole discretion.
3. The vendor will restore the service as soon as possible.
4. The vendor is not liable for any loss."""


def test_clear_and_vague_contracts_are_told_apart():
    clear, vague = sla.scan(CLEAR), sla.scan(VAGUE)
    assert clear.topics == {"uptime": "clear", "penalty": "clear", "response": "not_mentioned",
                            "recovery": "clear", "breach_notice": "clear"}
    assert not any(c.problems for c in clear.clauses)
    assert vague.topics == {"uptime": "flagged", "penalty": "flagged", "recovery": "flagged",
                            "response": "not_mentioned", "breach_notice": "missing"}
    assert "\n" not in vague.clauses[0].text and "efforts to keep" in vague.clauses[0].text
    assert "Uptime: no percentage" in vague.clauses[0].problems
    assert 'Hard to enforce: "sole discretion"' in vague.clauses[1].problems
    assert vague.clauses[-1].problems == ['Hard to enforce: "not liable"']


def test_the_number_of_a_list_item_is_not_an_amount():
    for number in ("2.", "2)", "2.3", "2.3.1"):
        clause = sla.scan(f"{number} The vendor shall pay a service credit.").clauses[0]
        assert clause.problems == ["Penalty: no amount"]


def test_a_text_without_any_promise_misses_every_required_topic():
    assert set(sla.scan("This is a letter about parking.").topics.values()) == {
        "missing", "not_mentioned"}


# --- Breach clocks, with a fixed time ---

AWARE = datetime(2026, 12, 22, 10, tzinfo=timezone.utc)  # a Tuesday
DEADLINE = AWARE + timedelta(hours=72)


def clock(regime, duty, now=AWARE, risk="high", security=False, sent=None):
    return next(c for c in breach.clocks([regime], AWARE, risk, security, sent or {}, now)
                if c.duty == duty)


@pytest.mark.parametrize("regime", ["gdpr", "egypt_pdpl"])
@pytest.mark.parametrize("now, status, left", [
    (AWARE, "RUNNING", 72 * 3600),
    (DEADLINE - timedelta(hours=24, seconds=1), "RUNNING", 24 * 3600 + 1),
    (DEADLINE - timedelta(hours=24), "WARNING", 24 * 3600),
    (DEADLINE - timedelta(seconds=1), "WARNING", 1),
    (DEADLINE, "WARNING", 0),  # exactly at the deadline is not late
    (DEADLINE + timedelta(seconds=1), "OVERDUE", -1)])
def test_72_hours_before_at_and_after_the_deadline(regime, now, status, left):
    found = clock(regime, "authority", now)
    assert (found.status, found.deadline, found.seconds_left) == (status, DEADLINE, left)


def test_a_notice_stops_the_clock():
    key = ("gdpr", "authority")
    later = DEADLINE + timedelta(days=30)
    assert clock(*key, later, sent={key: DEADLINE}).status == "SENT_ON_TIME"
    late = clock(*key, later, sent={key: DEADLINE + timedelta(seconds=1)})
    assert (late.status, late.seconds_left) == ("SENT_LATE", -1)


def test_no_number_in_the_law_means_no_countdown():
    found = clock("gdpr", "people")
    assert (found.status, found.deadline, found.seconds_left) == ("NO_FIXED_DEADLINE", None, None)
    found = clock("egypt_pdpl", "authority", security=True)
    assert (found.status, found.deadline) == ("IMMEDIATE", None)


@pytest.mark.parametrize("risk, authority, people", [
    ("unlikely", "NOT_NEEDED", "NOT_NEEDED"), ("risk", "RUNNING", "NOT_NEEDED"),
    ("high", "RUNNING", "NO_FIXED_DEADLINE"), ("unknown", "RUNNING", "NO_FIXED_DEADLINE")])
def test_gdpr_depends_on_the_risk_but_the_egyptian_law_does_not(risk, authority, people):
    assert clock("gdpr", "authority", risk=risk).status == authority
    assert clock("gdpr", "people", risk=risk).status == people
    assert clock("egypt_pdpl", "authority", risk=risk).status == "RUNNING"


def test_egypt_three_working_days_start_with_the_report_to_the_center():
    assert clock("egypt_pdpl", "people").status == "WAITING"
    reported = datetime(2026, 12, 23, 9, tzinfo=timezone.utc)  # Wednesday
    found = clock("egypt_pdpl", "people", sent={("egypt_pdpl", "authority"): reported})
    # Thursday, then Friday and Saturday off, Sunday, Monday. Cairo is UTC+2 in winter.
    assert found.deadline == datetime(2026, 12, 28, 21, 59, 59, tzinfo=timezone.utc)


def test_holidays_and_cairo_midnight_move_the_working_days():
    calendar = breach.RULES.calendar.model_copy(update={"holidays": [date(2026, 12, 27)]})
    start = datetime(2026, 12, 23, 22, 30, tzinfo=timezone.utc)  # already Thursday in Cairo
    assert breach.working_days_after(start, 1, calendar) == datetime(
        2026, 12, 28, 21, 59, 59, tzinfo=timezone.utc)
    summer = datetime(2026, 7, 5, 9, tzinfo=timezone.utc)  # summer time: UTC+3
    assert breach.working_days_after(summer, 1, calendar).hour == 20


def test_only_the_verified_numbers_are_in_the_rules():
    found = {(r.id, d.id): (d.amount, d.unit, d.from_) for r in breach.RULES.regimes
             for d in r.duties}
    assert found == {
        ("gdpr", "authority"): (72, "hours", "aware"), ("gdpr", "people"): (None, None, "aware"),
        ("egypt_pdpl", "authority"): (72, "hours", "aware"),
        ("egypt_pdpl", "people"): (3, "working_days", "authority")}


@pytest.mark.parametrize("change", [{"unit": None}, {"amount": 0}, {"source": ""},
                                    {"from": "unknown"}])
def test_a_broken_rule_file_is_refused(change):
    rules = load("breach_rules")
    rules["regimes"][0]["duties"][0].update(change)
    with pytest.raises(ValidationError):
        breach.Rules.model_validate(rules)


def test_every_status_that_needs_people_has_an_escalation():
    csirt = load("csirt")
    assert set(csirt["escalation"]) == set(breach.OPEN)
    assert {name for names in csirt["escalation"].values() for name in names} <= set(
        csirt["roles"])
    for activity in csirt["activities"]:
        letters = [activity[role] for role in csirt["roles"]]
        assert letters.count("A") == 1 and "R" in letters and set(letters) <= set("RACI")


# --- After-action review ---

def moments(detected=0, contained=None, resolved=None, first=None):
    values = {"first_event_at": first, "detected_at": detected, "contained_at": contained,
              "resolved_at": resolved}
    return {name: None if value is None else AWARE + timedelta(seconds=value)
            for name, value in values.items()}


def test_known_times_give_known_results():
    found = aar.measure(moments(first=-300, contained=901, resolved=14_400), 1)
    assert [(m.name, m.seconds, m.result) for m in found] == [
        ("mttd", 300, "MET"), ("mttc", 901, "MISSED"), ("mttr", 14_400, "MET")]
    assert found[1].text == "15 min 1 s, target 15 min"


def test_missing_times_are_not_available_and_never_guessed():
    found = aar.measure(moments(contained=0), 4)
    assert [(m.seconds, m.result) for m in found] == [
        (None, "NOT_AVAILABLE"), (0, "MET"), (None, "NOT_AVAILABLE")]
    assert "first_event_at missing" in found[0].text


def test_advice_needs_a_fact_behind_it():
    assert aar.advice({"mttd_missed": [], "plan_missing": ["web has no plan"]}) == [{
        "rule": "plan_missing", "policy": "Business continuity policy",
        "recommendation": "Write and test a recovery plan for this asset.",
        "because": ["web has no plan"]}]


# --- PDF ---

def words(pdf: bytes) -> str:
    document = pypdfium2.PdfDocument(pdf)
    return " ".join(" ".join(page.get_textpage().get_text_range() for page in document).split())


def test_pdf_shows_everything_and_no_markup_is_run():
    report = Report(title="Review <b>1</b> & more", facts={"Owner": "Ops"}, sections=[
        Section(title="Part", text=["one\ntwo"], columns=["A", "B"],
                rows=[["<img src='x'/>", "word " * 3000], ["last", "row"]])])
    pdf = to_pdf(report)
    text = words(pdf)
    assert pdf.startswith(b"%PDF-") and pdf == to_pdf(report)
    for part in ("Review <b>1</b> & more", "Owner: Ops", "<img src='x'/>", "last", "synthetic"):
        assert part in text
    assert "cannot be printed" not in text


def test_pdf_says_when_a_character_cannot_be_printed():
    assert "The JSON report has them" in words(to_pdf(
        Report(title="\u0645\x00", facts={}, sections=[])))
