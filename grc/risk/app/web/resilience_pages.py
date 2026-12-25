"""M12 screens: continuity, vendors, breach clocks, CSIRT and after-action reviews.
They use the same services and rules as the API."""
import re
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, File, Request, UploadFile
from pydantic import ValidationError

from grc.risk.app.api.resilience import pdf
from grc.risk.app.api.risks import Db
from grc.risk.app.domain import aar as aar_rules
from grc.risk.app.domain import breach, recovery, sla
from grc.risk.app.domain.report import Report
from grc.risk.app.ingestion.fixtures import load_assets
from grc.risk.app.schemas import resilience as schema
from grc.risk.app.services import (aar, bia, breaches, compliance, continuity, incidents, reports,
                                    vendors)
from grc.risk.app.web.pages import PAGE, Role, Typed, go, problem, show, templates
from shared.services.errors import ApiError

router = APIRouter(prefix="/ui", include_in_schema=False)
templates.env.filters["span"] = aar_rules.span

NOTICE_FIELDS = [("sent_at", "Sent at (UTC)", "datetime-local"),
                 ("reference", "Reference: case number, portal receipt or letter", "long")]
CSIRT_FIELDS = [("person", "Person", "text"), ("contact", "Phone or email (synthetic)", "text"),
                ("backup", "Backup person", "text")]


def number(text: str):
    """Only a whole number is converted; the model refuses the rest."""
    text = text.strip()
    return int(text) if re.fullmatch(r"-?[0-9]{1,10}", text) else text


def moment(text: str) -> str:
    """A browser sends local time without a zone. The label says UTC."""
    return f"{text}Z" if re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d)?", text) else text


def chosen(typed: dict[str, str], prefix: str) -> list[str]:
    """The ticked boxes, named `prefix:value`."""
    return [name.removeprefix(prefix) for name in typed if name.startswith(prefix)]


def lines(text: str, names: tuple[str, ...], numbers: set[str]) -> list[dict]:
    """One item per line, its parts divided by |. The browser runs no script (ADR 0003)."""
    result = []
    for line in filter(str.strip, text.splitlines()):
        parts = [part.strip() for part in line.split("|")]
        if len(parts) != len(names):
            raise ApiError(422, "WRONG_LINE", f"Write {' | '.join(names)} in this line: {line}")
        result.append({name: number(part) if name in numbers else part
                       for name, part in zip(names, parts)})
    return result


# --- Continuity ---

def _continuity(request: Request, session: Db, role: str, status: int = 200, **values):
    return show(request, "continuity.html", status, role=role, tiers=recovery.RULES["tiers"],
                services=continuity.list_services(session), assets=load_assets().values(),
                criticality=continuity.criticality(session),
                plans={row.asset_id: row for row in continuity.list_plans(session)}, **values)


@router.get("/continuity")
def continuity_page(request: Request, session: Db, role: Role):
    return _continuity(request, session, role)


@router.post("/continuity/services")
def add_service(request: Request, session: Db, role: Role, typed: Typed):
    try:
        continuity.create_service(session, schema.ServiceCreate(
            name=typed.get("name", ""), owner=typed.get("owner", ""),
            rationale=typed.get("rationale", ""), asset_ids=chosen(typed, "asset:"),
            criticality_tier=number(typed.get("criticality_tier", "")),
            mtd_minutes=number(typed.get("mtd_minutes", ""))), role, request.state.request_id)
    except (ValidationError, ApiError) as error:
        return _continuity(request, session, role, 422, form=typed, error=problem(error))
    return go("/ui/continuity")


@router.post("/continuity/services/{service_id}/retire")
def retire_service(request: Request, session: Db, role: Role, service_id: UUID):
    try:
        continuity.retire_service(session, service_id, role, request.state.request_id)
    except ApiError as error:
        return _continuity(request, session, role, error.status_code, error=problem(error))
    return go("/ui/continuity")


def _recovery(request: Request, session: Db, role: str, asset_id: UUID, status: int = 200,
              **values):
    asset = bia.get_asset(asset_id)
    return show(request, "recovery.html", status, role=role, asset=asset, rules=recovery.RULES,
                times=continuity.times_now(session)[asset_id],
                plans=continuity.plan_history(session, asset_id, 20, 0),
                reviews=continuity.list_site_reviews(session, asset_id, 5, 0), **values)


@router.get("/continuity/{asset_id}")
def recovery_page(request: Request, session: Db, role: Role, asset_id: UUID):
    return _recovery(request, session, role, asset_id)


@router.post("/continuity/{asset_id}/plan")
def add_plan(request: Request, session: Db, role: Role, asset_id: UUID, typed: Typed):
    test = None
    if typed.get("tested_on"):
        test = {"tested_on": typed["tested_on"], "passed": typed.get("passed") == "yes",
                "restore_minutes": number(typed.get("test_restore", "")),
                "resume_minutes": number(typed.get("test_resume", ""))}
    try:
        steps = lines(typed.get("steps", ""), ("phase", "minutes", "responsible", "name"),
                      {"minutes"})
        continuity.create_plan(session, schema.PlanCreate.model_validate({
            "asset_id": asset_id, "owner": typed.get("owner", ""), "steps": steps,
            "backup_interval_minutes": number(typed.get("backup_interval_minutes", "")),
            "documents": chosen(typed, "doc:"), "last_test": test}), role,
            request.state.request_id)
    except (ValidationError, ApiError) as error:
        return _recovery(request, session, role, asset_id, 422, form=typed, error=problem(error))
    return go(f"/ui/continuity/{asset_id}")


@router.post("/continuity/{asset_id}/sites")
def compare_sites(request: Request, session: Db, role: Role, asset_id: UUID, typed: Typed):
    names = ("site_type", "provider", "ready_minutes", "data_loss_minutes", "yearly_cost")
    try:
        options = lines(typed.get("options", ""), names, set(names[2:]))
        continuity.review_sites(session, schema.SiteRequest.model_validate({
            "asset_id": asset_id, "budget": number(typed.get("budget", "")),
            "options": options}), role, request.state.request_id)
    except (ValidationError, ApiError) as error:
        return _recovery(request, session, role, asset_id, 422, sites=typed, error=problem(error))
    return go(f"/ui/continuity/{asset_id}#sites")


# --- Vendors ---

def _vendors(request: Request, session: Db, role: str, status: int = 200, **values):
    return show(request, "vendors.html", status, role=role, assets=load_assets().values(),
                vendors=vendors.list_vendors(session), **values)


@router.get("/vendors")
def vendors_page(request: Request, session: Db, role: Role):
    return _vendors(request, session, role)


@router.post("/vendors")
def add_vendor(request: Request, session: Db, role: Role, typed: Typed):
    try:
        row = vendors.create(session, schema.VendorCreate(
            **{name: typed.get(name, "") for name in ("name", "service", "contact")},
            asset_ids=chosen(typed, "asset:")), role, request.state.request_id)
    except (ValidationError, ApiError) as error:
        return _vendors(request, session, role, 422, form=typed, error=problem(error))
    return go(f"/ui/vendors/{row.vendor_id}")


def _vendor(request: Request, session: Db, role: str, vendor_id: UUID, status: int = 200,
            **values):
    return show(request, "vendor.html", status, role=role, rules=sla.RULES,
                v=vendors.view(session, vendors.get(session, vendor_id)), **values)


@router.get("/vendors/{vendor_id}")
def vendor_page(request: Request, session: Db, role: Role, vendor_id: UUID):
    return _vendor(request, session, role, vendor_id)


@router.post("/vendors/{vendor_id}/sla")
def add_sla(request: Request, session: Db, role: Role, vendor_id: UUID, typed: Typed,
            file: Annotated[UploadFile | None, File()] = None):
    terms = {name: number(typed[name]) if name.endswith("_minutes") else typed[name]
             for name in sla.Terms.model_fields if typed.get(name, "").strip()}
    try:
        text, name = typed.get("text", ""), typed.get("source_name", "")
        if file and file.filename:
            text = vendors.read_file(file.filename, file.file.read(vendors.MAX_BYTES + 1))
            name = name or file.filename
        vendors.add_sla(session, vendor_id, schema.SlaCreate.model_validate(
            {"source_name": name, "text": text, "terms": terms}), role, request.state.request_id)
    except (ValidationError, ApiError) as error:
        return _vendor(request, session, role, vendor_id, 422, form=typed, error=problem(error))
    return go(f"/ui/vendors/{vendor_id}")


@router.post("/vendors/{vendor_id}/measurements")
def add_measurement(request: Request, session: Db, role: Role, vendor_id: UUID, typed: Typed):
    try:
        vendors.add_measurement(session, vendor_id, schema.MeasurementCreate.model_validate(
            {**typed, "downtime_minutes": number(typed.get("downtime_minutes", ""))}), role,
            request.state.request_id)
    except (ValidationError, ApiError) as error:
        return _vendor(request, session, role, vendor_id, 422, measured=typed,
                       error=problem(error))
    return go(f"/ui/vendors/{vendor_id}")


@router.post("/vendors/{vendor_id}/retire")
def retire_vendor(request: Request, session: Db, role: Role, vendor_id: UUID):
    try:
        vendors.retire(session, vendor_id, role, request.state.request_id)
    except ApiError as error:
        return _vendors(request, session, role, error.status_code, error=problem(error))
    return go("/ui/vendors")


# --- Breach clocks ---

@router.get("/breaches")
def breaches_page(request: Request, session: Db, role: Role):
    return show(request, "breaches.html", role=role, rules=breach.RULES, refresh=5,
                cases=breaches.list_cases(session, PAGE, 0))


def _assessment(typed: dict[str, str]) -> dict:
    return {"regimes": chosen(typed, "regime:"), "reason": typed.get("reason", ""),
            "risk_to_people": typed.get("risk_to_people", ""),
            "national_security": typed.get("national_security") == "yes"}


def _new_breach(request: Request, session: Db, role: str, status: int = 200, **values):
    return show(request, "new_breach.html", status, role=role, assets=load_assets().values(),
                incidents=incidents.list_incidents(session, False, PAGE, 0),
                rules=breach.RULES, **values)


@router.get("/breaches/new")
def new_breach_page(request: Request, session: Db, role: Role):
    return _new_breach(request, session, role, form=dict(request.query_params))


@router.post("/breaches/new")
def new_breach(request: Request, session: Db, role: Role, typed: Typed):
    try:
        case = breaches.create(session, schema.BreachCreate.model_validate({
            "asset_id": typed.get("asset_id", ""), "title": typed.get("title", ""),
            "incident_id": typed.get("incident_id") or None,
            "aware_at": moment(typed.get("aware_at", "")), "assessment": _assessment(typed)}),
            role, request.state.request_id)
    except (ValidationError, ApiError) as error:
        return _new_breach(request, session, role, 422, form=typed, error=problem(error))
    return go(f"/ui/breaches/{case.case_id}")


def _case(session: Db, case_id: UUID) -> schema.BreachRead:
    return breaches.view(session, breaches.get(session, case_id))


@router.get("/breaches/{case_id}")
def breach_page(request: Request, session: Db, role: Role, case_id: UUID):
    """The clocks. Forms are on their own pages, because this one reloads by itself."""
    case, now = _case(session, case_id), compliance.current(session)
    return show(request, "breach.html", role=role, case=case, open=breach.OPEN,
                behind=lambda regime, source: compliance.for_duty(now, regime, source),
                regimes=breach.REGIMES, refresh=5 if case.status == "OPEN" else None)


def _step(request: Request, session: Db, role: str, case_id: UUID, step: str, status: int = 200,
          **values):
    if step not in ("notice", "assessment", "close"):
        raise ApiError(404, "NOT_FOUND", "Unknown step")
    return show(request, "breach_step.html", status, role=role, step=step,
                case=_case(session, case_id), rules=breach.RULES, fields=NOTICE_FIELDS, **values)


@router.get("/breaches/{case_id}/{step}")
def breach_step_page(request: Request, session: Db, role: Role, case_id: UUID, step: str):
    return _step(request, session, role, case_id, step, form=dict(request.query_params))


@router.post("/breaches/{case_id}/{step}")
def breach_step(request: Request, session: Db, role: Role, case_id: UUID, step: str,
                typed: Typed):
    sender = role, request.state.request_id
    try:
        if step == "notice":
            breaches.notify(session, case_id, schema.NoticeCreate.model_validate({
                **typed, "sent_at": moment(typed.get("sent_at", "")),
                "late_reason": typed.get("late_reason", "").strip() or None}), *sender)
        elif step == "assessment":
            breaches.assess(session, case_id, schema.BreachAssessment.model_validate(
                _assessment(typed)), *sender)
        elif step == "close":
            breaches.close(session, case_id, schema.CaseClose.model_validate(typed), *sender)
        else:
            raise ApiError(404, "NOT_FOUND", "Unknown step")
    except (ValidationError, ApiError) as error:
        return _step(request, session, role, case_id, step, 422, form=typed,
                     error=problem(error))
    return go(f"/ui/breaches/{case_id}")


@router.get("/csirt")
def csirt_page(request: Request, session: Db, role: Role):
    return show(request, "csirt.html", role=role, team=breaches.csirt(session),
                fields=CSIRT_FIELDS)


@router.post("/csirt/{csirt_role}")
def assign(request: Request, session: Db, role: Role, csirt_role: schema.CsirtRole,
           typed: Typed):
    try:
        breaches.assign(session, csirt_role, schema.CsirtAssign.model_validate(typed), role,
                        request.state.request_id)
    except (ValidationError, ApiError) as error:
        return show(request, "csirt.html", 422, role=role, team=breaches.csirt(session),
                    fields=CSIRT_FIELDS, form={csirt_role: typed}, error=problem(error))
    return go("/ui/csirt")


# --- After-action reviews and reports ---

@router.get("/reviews")
def reviews_page(request: Request, session: Db, role: Role):
    return show(request, "reviews.html", role=role, reviews=aar.list_reviews(session, PAGE, 0),
                means=aar.mean_times(session), targets=aar_rules.RULES,
                incidents=incidents.list_incidents(session, False, PAGE, 0))


@router.post("/incidents/{incident_id}/review")
def write_review(request: Request, session: Db, role: Role, incident_id: UUID, typed: Typed):
    row = aar.create(session, incident_id, schema.ReviewCreate(
        notes=typed.get("notes", "").strip()[:5000] or None), role, request.state.request_id)
    return go(f"/ui/reviews/{row.aar_id}")


def _review(request: Request, session: Db, role: str, aar_id: UUID, status: int = 200, **values):
    return show(request, "review.html", status, role=role,
                r=aar.view(session, aar.get(session, aar_id)),
                report=reports.after_action(session, aar_id), **values)


@router.get("/reviews/{aar_id}")
def review_page(request: Request, session: Db, role: Role, aar_id: UUID):
    return _review(request, session, role, aar_id)


@router.post("/reviews/{aar_id}/sign")
def sign_review(request: Request, session: Db, role: Role, aar_id: UUID, typed: Typed):
    try:
        aar.sign(session, aar_id, schema.ReviewSign.model_validate(typed), role,
                 request.state.request_id)
    except (ValidationError, ApiError) as error:
        return _review(request, session, role, aar_id, 422, form=typed, error=problem(error))
    return go(f"/ui/reviews/{aar_id}")


@router.get("/reviews/{aar_id}/report.pdf")
def review_pdf(session: Db, role: Role, aar_id: UUID):
    return pdf(reports.after_action(session, aar_id), f"aar-{aar_id}")


@router.get("/reviews/{aar_id}/report.json")
def review_json(session: Db, role: Role, aar_id: UUID) -> Report:
    return reports.after_action(session, aar_id)


@router.get("/reports/continuity.pdf")
def continuity_pdf(session: Db, role: Role):
    return pdf(reports.resilience(session), "continuity")


@router.get("/reports/continuity.json")
def continuity_json(session: Db, role: Role) -> Report:
    return reports.resilience(session)
