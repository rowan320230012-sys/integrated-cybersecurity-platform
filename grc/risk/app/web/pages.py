"""Screens for the CISO (ADR 0003). They use the same services and rules as the API."""
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Annotated, get_args
from urllib.parse import urlencode
from uuid import UUID

from fastapi import APIRouter, Depends, FastAPI, Form, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import TypeAdapter, ValidationError

from grc.risk.app.api.risks import Db
from grc.risk.app.domain import threat_model, treatment_effect
from grc.risk.app.domain.methodologies import METHODS, level_order
from grc.risk.app.domain.methodologies.common import ALL_RULES
from grc.risk.app.domain.methodologies.nist import Level
from grc.risk.app.ingestion.fixtures import load_assets
from grc.risk.app.schemas.assessment import AssessmentCreate
from grc.risk.app.schemas.bia import BiaCreate
from grc.risk.app.schemas.finding import PatchCreate
from grc.risk.app.schemas.optimizer import OptimizeRequest, SafeguardCreate
from grc.risk.app.schemas.risk import RiskCreate
from grc.risk.app.schemas.treatment import (DecisionCreate, ExceptionCreate, PlanStart,
                                            TreatmentCreate)
from grc.risk.app.services import (approvals, assessments, bia, compliance, findings, incidents,
                                    optimizer, patches, risk_register, timeline, treatments)
from grc.risk.app.web import auth
from shared.models.finding import Stride
from shared.services.errors import ApiError

HERE = Path(__file__).parent
LEVELS = [level.value for level in Level]
NAMES = {name: method.CONFIG["name"] for name, method in METHODS.items()}
PAGE = 200  # rows shown per screen
_DUE = ("due_date", "Due date", "date")
_UNTIL = ("valid_until", "Valid until", "date")
_COST = ("cost", "Cost (synthetic, whole number)", "number")
_WHO = ("responsible", "Responsible person", "text")
TREATMENT_FIELDS = {
    "mitigate": [("safeguard", "Safeguard to add", "text"), _WHO, _DUE, _COST],
    "transfer": [("transfer_type", "Type", ["cyber_insurance", "outsourcing"]),
                 ("third_party", "Third party", "text"),
                 ("coverage", "What they take over, and what stays with us", "long"),
                 _UNTIL, _COST],
    "avoid": [("activity_to_stop", "Activity to stop", "long"),
              ("business_effect", "Effect on the business", "long"), _WHO, _DUE],
    "accept": [("reason", "Why should this risk be accepted?", "long"), _UNTIL]}
EXCEPTION_FIELDS = [("policy", "Policy that will not be followed", "text"),
                    ("reason", "Reason", "long"),
                    ("compensating_controls", "Controls used instead", "long"), _UNTIL]

templates = Jinja2Templates(HERE / "templates")
templates.env.filters["label"] = lambda text: str(text).replace("_", " ").capitalize()
templates.env.filters["when"] = lambda moment: moment.strftime("%Y-%m-%d %H:%M:%S UTC")
templates.env.filters["hostname"] = lambda asset_id: load_assets()[asset_id].hostname

public = APIRouter(include_in_schema=False)
Role = Annotated[str, Depends(auth.signed_in_role)]
router = APIRouter(prefix="/ui", include_in_schema=False)


def show(request: Request, page: str, status: int = 200, **values):
    return templates.TemplateResponse(request, page, values, status_code=status)


async def form_text(request: Request) -> dict[str, str]:
    return {name: value for name, value in (await request.form()).items()
            if isinstance(value, str)}


Typed = Annotated[dict[str, str], Depends(form_text)]


def go(path: str) -> RedirectResponse:
    return RedirectResponse(path, status_code=303)


def problem(error: ValidationError | ApiError) -> str:
    if isinstance(error, ApiError):
        return str(error.detail)
    return "; ".join(f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in error.errors())


@public.get("/")
def home():
    return go("/ui/dashboard")


@public.get("/ui/login")
def login_page(request: Request):
    return show(request, "login.html")


@public.post("/ui/login")
def login(request: Request, key: Annotated[str, Form()] = ""):
    token = auth.sign_in(key)
    if token is None:
        return show(request, "login.html", 401, error="This key cannot open the GRC screens.")
    reply = go("/ui/dashboard")
    reply.set_cookie(auth.COOKIE, token, max_age=auth.LIFETIME, httponly=True, samesite="strict")
    return reply


@public.post("/ui/logout")
def logout(request: Request):
    auth.sign_out(request)
    reply = go("/ui/login")
    reply.delete_cookie(auth.COOKIE)
    return reply


@router.get("/risks")
def risks_page(request: Request, session: Db, role: Role):
    order = list(METHODS)
    rows = sorted(risk_register.list_risks(session, None, PAGE, 0), key=lambda r: (
        (order.index(r.method), -level_order(r.method).index(r.inherent_level)) if r.method
        else (len(order), 0)))
    waiting = {"finding": len(findings.list_findings(session, True, PAGE, 0)),
               "incident": len(incidents.list_incidents(session, True, PAGE, 0))}
    return show(request, "risks.html", role=role, risks=rows, names=NAMES, waiting=waiting,
                refresh=5)


def _new_risk(request: Request, role: str, status: int = 200, **values):
    return show(request, "new_risk.html", status, role=role, assets=load_assets().values(),
                strides=[s.value for s in Stride], **values)


@router.get("/risks/new")
def new_risk_page(request: Request, role: Role):
    """Links on the threat model page fill in the form. Nothing is saved until it is sent."""
    return _new_risk(request, role, form=dict(request.query_params))


@router.post("/risks/new")
def new_risk(request: Request, session: Db, role: Role, asset_id: Annotated[str, Form()] = "",
             title: Annotated[str, Form()] = "", description: Annotated[str, Form()] = "",
             risk_owner: Annotated[str, Form()] = "", stride: Annotated[str, Form()] = ""):
    form = {"asset_id": asset_id, "title": title, "description": description,
            "risk_owner": risk_owner.strip() or None, "stride": stride or None}
    try:
        risk = risk_register.create_risk(session, RiskCreate.model_validate(form), role,
                                         request.state.request_id)
    except (ValidationError, ApiError) as error:
        return _new_risk(request, role, 422, error=problem(error), form=form)
    return go(f"/ui/risks/{risk.risk_id}")


def _risk(request: Request, session: Db, role: str, risk_id: UUID, status: int = 200, **values):
    risk = risk_register.get_risk(session, risk_id)
    known = findings.list_findings(session, False, PAGE, 0, risk.asset_id)
    alerts = incidents.list_incidents(session, False, PAGE, 0, risk.asset_id)
    plans = treatments.list_for_risk(session, risk_id)
    now = compliance.current(session)
    return show(request, "risk.html", status, role=role, risk=risk, levels=LEVELS, names=NAMES,
                compliance=now, controls=compliance.for_risk(session, risk_id, now),
                suggested=compliance.suggestions(session, risk_id, now),
                strategies=TREATMENT_FIELDS, next_status=treatments.NEXT,
                treatments=plans, signed={t.treatment_id: approvals.view(session, t.approval)
                                          for t in plans if t.approval},
                history=assessments.history(session, risk_id, PAGE, 0),
                linked=[f for f in known if risk_id in f.risk_ids],
                others=[f for f in known if risk_id not in f.risk_ids],
                linked_incidents=[i for i in alerts if risk_id in i.risk_ids],
                other_incidents=[i for i in alerts if risk_id not in i.risk_ids], **values)


@router.get("/risks/{risk_id}")
def risk_page(request: Request, session: Db, role: Role, risk_id: UUID):
    return _risk(request, session, role, risk_id)


@router.get("/risks/{risk_id}/timeline")
def timeline_page(request: Request, session: Db, role: Role, risk_id: UUID):
    return show(request, "timeline.html", role=role, risk=risk_register.get_risk(session, risk_id),
                events=timeline.read(session, risk_id).events)


@router.post("/risks/{risk_id}/assess")
def assess(request: Request, session: Db, role: Role, risk_id: UUID,
           initiation: Annotated[str, Form()] = "", adverse: Annotated[str, Form()] = "",
           impact: Annotated[str, Form()] = "", rationale: Annotated[str, Form()] = ""):
    form = {"method": "nist_sp_800_30", "rationale": rationale, "inputs": {
        "likelihood_of_initiation_or_occurrence": initiation,
        "likelihood_of_adverse_impact": adverse, "impact": impact}}
    try:
        assessments.assess_risk(session, risk_id, TypeAdapter(AssessmentCreate).validate_python(
            form), role, request.state.request_id)
    except ValidationError as error:
        return _risk(request, session, role, risk_id, 422, error=problem(error))
    return go(f"/ui/risks/{risk_id}")


def _assess(request: Request, session: Db, role: str, risk_id: UUID, method: str,
            status: int = 200, form: dict | None = None, **values):
    if method not in METHODS:
        raise ApiError(404, "NOT_FOUND", "Unknown method")
    risk = risk_register.get_risk(session, risk_id)
    if form is None:  # start from the last assessment, if it used this method
        last = assessments.latest(session, risk_id)
        form = last.inputs if last and last.method == method else {}
    fields = [{"name": name, "text": field.description or name.replace("_", " ").capitalize(),
               "choices": get_args(field.annotation),
               "long": any(getattr(rule, "max_length", 0) == 5000 for rule in field.metadata)}
              for name, field in METHODS[method].Inputs.model_fields.items()]
    return show(request, "assess.html", status, role=role, risk=risk, form=form, fields=fields,
                config=METHODS[method].CONFIG, **values)


@router.get("/risks/{risk_id}/assess/{method}")
def assess_page(request: Request, session: Db, role: Role, risk_id: UUID, method: str):
    return _assess(request, session, role, risk_id, method)


@router.post("/risks/{risk_id}/assess/{method}")
def assess_with(request: Request, session: Db, role: Role, risk_id: UUID, method: str,
                typed: Typed):
    if method not in METHODS:
        raise ApiError(404, "NOT_FOUND", "Unknown method")
    # A form sends text. It becomes a number only where the method lists that number.
    allowed = {name: {str(value): value for value in get_args(field.annotation)}
               for name, field in METHODS[method].Inputs.model_fields.items()}
    inputs = {name: allowed.get(name, {}).get(text, text) for name, text in typed.items()
              if name != "rationale"}
    try:
        data = TypeAdapter(AssessmentCreate).validate_python(
            {"method": method, "inputs": inputs, "rationale": typed.get("rationale", "")})
        assessments.assess_risk(session, risk_id, data, role, request.state.request_id)
    except ValidationError as error:
        return _assess(request, session, role, risk_id, method, 422, typed, error=problem(error))
    return go(f"/ui/risks/{risk_id}")


@router.post("/risks/{risk_id}/link")
def link(request: Request, session: Db, role: Role, risk_id: UUID,
         finding_id: Annotated[UUID, Form()]):
    try:
        findings.link_by_hand(session, risk_id, finding_id, role, request.state.request_id)
    except ApiError as error:
        return _risk(request, session, role, risk_id, 422, error=problem(error))
    return go(f"/ui/risks/{risk_id}")


@router.post("/risks/{risk_id}/patch")
def patch(request: Request, session: Db, role: Role, risk_id: UUID, typed: Typed,
          finding_id: Annotated[UUID, Form()]):
    # The browser sends local time without a zone; the form asks for UTC.
    form = {"result": typed.get("result"), "evidence": typed.get("evidence"),
            "checked_at": typed.get("checked_at", "") + "Z"}
    try:
        patches.record(session, finding_id, PatchCreate.model_validate(form), role,
                       request.state.request_id)
    except (ValidationError, ApiError) as error:
        return _risk(request, session, role, risk_id, 422, error=problem(error))
    return go(f"/ui/risks/{risk_id}")


@router.post("/risks/{risk_id}/link-incident")
def link_incident(request: Request, session: Db, role: Role, risk_id: UUID,
                  incident_id: Annotated[UUID, Form()]):
    try:
        incidents.link_by_hand(session, risk_id, incident_id, role, request.state.request_id)
    except ApiError as error:
        return _risk(request, session, role, risk_id, 422, error=problem(error))
    return go(f"/ui/risks/{risk_id}")


@router.post("/risks/{risk_id}/link-control")
def link_control(request: Request, session: Db, role: Role, risk_id: UUID,
                 control_id: Annotated[str, Form()] = ""):
    try:
        compliance.link(session, risk_id, control_id, role, request.state.request_id)
    except ApiError as error:
        return _risk(request, session, role, risk_id, 422, error=problem(error))
    return go(f"/ui/risks/{risk_id}")


@router.post("/risks/{risk_id}/unlink-control")
def unlink_control(request: Request, session: Db, role: Role, risk_id: UUID,
                   control_id: Annotated[str, Form()] = ""):
    try:
        compliance.unlink(session, risk_id, control_id, role, request.state.request_id)
    except ApiError as error:
        return _risk(request, session, role, risk_id, 422, error=problem(error))
    return go(f"/ui/risks/{risk_id}")


@router.get("/incidents")
def incidents_page(request: Request, session: Db, role: Role):
    return show(request, "incidents.html", role=role, refresh=5,
                incidents=incidents.list_incidents(session, False, PAGE, 0))


@router.get("/findings")
def findings_page(request: Request, session: Db, role: Role):
    return show(request, "findings.html", role=role, refresh=5,
                findings=findings.list_findings(session, False, PAGE, 0))


@router.get("/assets")
def assets_page(request: Request, session: Db, role: Role):
    return show(request, "assets.html", role=role, assets=load_assets().values(),
                risks=risk_register.list_risks(session, None, PAGE, 0))


@router.get("/threats")
def threats_page(request: Request, session: Db, role: Role):
    assets = load_assets()
    registered = defaultdict(list)
    for risk in risk_register.list_risks(session, None, PAGE, 0):
        registered[risk.asset_id, risk.stride].append(risk)
    return show(request, "threats.html", role=role, spofs=threat_model.find_spofs(assets),
                models=[threat_model.model_asset(asset, assets) for asset in assets.values()],
                config=threat_model.CONFIG, registered=registered,
                proven=Counter((f.asset_id, f.stride)
                               for f in findings.list_findings(session, False, PAGE, 0)),
                add_risk=lambda asset_id, stride, title: "/ui/risks/new?" + urlencode(
                    {"asset_id": asset_id, "stride": stride, "title": title}))


@router.get("/bia")
def bia_page(request: Request, session: Db, role: Role):
    return show(request, "bia.html", role=role, rows=bia.current(session))


def _bia_asset(request: Request, session: Db, role: str, asset_id: UUID, status: int = 200,
               values: dict | None = None, **more):
    asset = bia.get_asset(asset_id)
    rows = bia.history(session, asset_id, PAGE, 0)
    origin = rows[0] if rows else asset
    return show(request, "bia_asset.html", status, role=role, asset=asset, history=rows,
                values=values or {name: getattr(origin, name) for name in bia.TIMES}, **more)


@router.get("/bia/{asset_id}")
def bia_asset_page(request: Request, session: Db, role: Role, asset_id: UUID):
    return _bia_asset(request, session, role, asset_id)


@router.post("/bia/{asset_id}")
def bia_assess(request: Request, session: Db, role: Role, asset_id: UUID,
               mtd_minutes: Annotated[str, Form()] = "", rto_minutes: Annotated[str, Form()] = "",
               wrt_minutes: Annotated[str, Form()] = "", rpo_minutes: Annotated[str, Form()] = "",
               rationale: Annotated[str, Form()] = ""):
    typed = {"mtd_minutes": mtd_minutes, "rto_minutes": rto_minutes, "wrt_minutes": wrt_minutes,
             "rpo_minutes": rpo_minutes, "rationale": rationale}
    # A form sends text. Only whole numbers are converted; the model refuses the rest.
    form = {name: int(text) if name in bia.TIMES and re.fullmatch(r"-?[0-9]{1,9}", text) else text
            for name, text in typed.items()}
    try:
        bia.assess(session, BiaCreate(asset_id=asset_id, **form), role, request.state.request_id)
    except (ValidationError, ApiError) as error:
        return _bia_asset(request, session, role, asset_id, 422, typed, error=problem(error))
    return go(f"/ui/bia/{asset_id}")


def _treat(request: Request, session: Db, role: str, risk_id: UUID, strategy: str,
           status: int = 200, **values):
    if strategy not in TREATMENT_FIELDS:
        raise ApiError(404, "NOT_FOUND", "Unknown strategy")
    return show(request, "treat.html", status, role=role, strategy=strategy,
                risk=risk_register.get_risk(session, risk_id),
                fields=TREATMENT_FIELDS[strategy], **values)


@router.get("/risks/{risk_id}/treat/{strategy}")
def treat_page(request: Request, session: Db, role: Role, risk_id: UUID, strategy: str):
    """Links on the optimizer page fill in the form. Nothing is saved until it is sent."""
    return _treat(request, session, role, risk_id, strategy, form=dict(request.query_params))


@router.post("/risks/{risk_id}/treat/{strategy}")
def treat(request: Request, session: Db, role: Role, risk_id: UUID, strategy: str, typed: Typed):
    form = {**typed, "strategy": strategy}
    if re.fullmatch(r"[0-9]{1,10}", typed.get("cost", "")):
        form["cost"] = int(typed["cost"])
    try:
        row = treatments.create(session, risk_id, TypeAdapter(TreatmentCreate).validate_python(
            form), role, request.state.request_id)
    except (ValidationError, ApiError) as error:
        return _treat(request, session, role, risk_id, strategy, 422, form=typed,
                      error=problem(error))
    return go(f"/ui/approvals/{row.approval_id}" if row.approval_id else f"/ui/risks/{risk_id}")


@router.post("/treatments/{treatment_id}/status")
def treatment_status(request: Request, session: Db, role: Role, treatment_id: UUID,
                     risk_id: Annotated[UUID, Form()], status: Annotated[str, Form()]):
    try:
        treatments.change_status(session, treatment_id, status, role, request.state.request_id)
    except ApiError as error:
        return _risk(request, session, role, risk_id, 409, error=problem(error))
    return go(f"/ui/risks/{risk_id}")


def _optimizer(request: Request, session: Db, role: str, status: int = 200, **values):
    every = optimizer.list_safeguards(session, include_retired=True)
    return show(request, "optimizer.html", status, role=role, names=NAMES,
                risk_count={name: len(optimizer.risks_of(session, name)) for name in METHODS},
                safeguards=[s for s in every if not s.retired],
                titles={s.safeguard_id: s.name + (" (retired)" if s.retired else "")
                        for s in every},
                runs=optimizer.list_runs(session, PAGE, 0), rules=treatment_effect.RULES, **values)


@router.get("/optimizer")
def optimizer_page(request: Request, session: Db, role: Role):
    return _optimizer(request, session, role)


@router.post("/optimizer")
def optimize(request: Request, session: Db, role: Role, typed: Typed):
    try:
        row = optimizer.run(session, OptimizeRequest.model_validate(_whole(typed, "budget")), role,
                            request.state.request_id)
    except (ValidationError, ApiError) as error:
        return _optimizer(request, session, role, 422, form=typed, error=problem(error))
    return go(f"/ui/optimizer/{row.optimization_id}")


def _optimization(request: Request, session: Db, role: str, optimization_id: UUID,
                  status: int = 200, **values):
    run = optimizer.get_run(session, optimization_id)
    started = treatments.from_plan(session, run)
    return show(request, "optimization.html", status, role=role, names=NAMES, start=_start, run=run,
                started=started, done={(str(t.risk_id), t.plan["safeguard"]) for t in started
                                       if t.state != "CANCELLED"},
                titles={r["risk_id"]: r["title"] for r in run.result["risks"]}, **values)


@router.get("/optimizer/{optimization_id}")
def optimization_page(request: Request, session: Db, role: Role, optimization_id: UUID):
    return _optimization(request, session, role, optimization_id)


@router.post("/optimizer/{optimization_id}/start")
def start_plan(request: Request, session: Db, role: Role, optimization_id: UUID, typed: Typed):
    try:
        treatments.start_plan(session, optimization_id, PlanStart.model_validate(typed), role,
                              request.state.request_id)
    except (ValidationError, ApiError) as error:
        session.rollback()
        return _optimization(request, session, role, optimization_id, 422, form=typed,
                             error=problem(error))
    return go(f"/ui/optimizer/{optimization_id}")


def _start(safeguard: dict, risk: dict) -> str:
    """The treatment form, filled in. The full cost goes to the first risk only."""
    first = safeguard["effects"][0]["risk_id"] == risk["risk_id"]
    name = {"mitigate": "safeguard", "transfer": "coverage", "avoid": "activity_to_stop"}
    return (f"/ui/risks/{risk['risk_id']}/treat/{safeguard['strategy']}?" + urlencode(
        {name[safeguard["strategy"]]: safeguard["name"],
         "cost": safeguard["cost"] if first else 0}))


def _whole(typed: dict[str, str], name: str) -> dict:
    """A form sends text. Only a whole number is converted; the model refuses the rest."""
    text = typed.get(name, "")
    return {**typed, name: int(text)} if re.fullmatch(r"[0-9]{1,10}", text) else typed


def _safeguard(request: Request, session: Db, role: str, method: str, status: int = 200, **values):
    if method not in METHODS:
        raise ApiError(404, "NOT_FOUND", "Unknown method")
    return show(request, "new_safeguard.html", status, role=role, config=METHODS[method].CONFIG,
                rules=treatment_effect.RULES, risks=optimizer.risks_of(session, method)[:PAGE],
                fields={field: treatment_effect.values(method, field)
                        for field in treatment_effect.fields(method)},
                others=[s for s in optimizer.list_safeguards(session) if s.method == method],
                **values)


@router.get("/safeguards/new/{method}")
def safeguard_page(request: Request, session: Db, role: Role, method: str):
    return _safeguard(request, session, role, method)


@router.post("/safeguards/new/{method}")
def new_safeguard(request: Request, session: Db, role: Role, method: str, typed: Typed):
    if method not in METHODS:
        raise ApiError(404, "NOT_FOUND", "Unknown method")
    allowed = {field: {str(value): value for value in treatment_effect.values(method, field)}
               for field in treatment_effect.fields(method)}
    effects, links = defaultdict(dict), {"requires": [], "excludes": []}
    form = {name: value for name, value in _whole(typed, "cost").items() if "." not in name}
    for name, value in typed.items():
        if "." in name and value:
            left, right = name.split(".", 1)
            if left == "link":
                links.setdefault(value, []).append(right)
            else:
                effects[left][right] = allowed.get(right, {}).get(value, value)
    try:
        optimizer.create(session, SafeguardCreate.model_validate({
            **form, **links, "method": method,
            "effects": [{"risk_id": risk, "changes": changes}
                        for risk, changes in effects.items()]}), role, request.state.request_id)
    except (ValidationError, ApiError) as error:
        return _safeguard(request, session, role, method, 422, form=typed, error=problem(error))
    return go("/ui/optimizer")


@router.post("/safeguards/{safeguard_id}/retire")
def retire_safeguard(request: Request, session: Db, role: Role, safeguard_id: UUID):
    try:
        optimizer.retire(session, safeguard_id, role, request.state.request_id)
    except ApiError as error:
        return _optimizer(request, session, role, error.status_code, error=problem(error))
    return go("/ui/optimizer")


@router.get("/approvals")
def approvals_page(request: Request, session: Db, role: Role):
    return show(request, "approvals.html", role=role,
                rows=[approvals.view(session, row)
                      for row in approvals.list_approvals(session, None, PAGE, 0)])


def _approval(request: Request, session: Db, role: str, approval_id: UUID, status: int = 200,
              **values):
    row = approvals.get_approval(session, approval_id)
    risk = risk_register.get_risk(session, row.treatment.risk_id) if row.treatment else None
    return show(request, "approval.html", status, role=role, risk=risk,
                a=approvals.view(session, row), **values)


@router.get("/approvals/{approval_id}")
def approval_page(request: Request, session: Db, role: Role, approval_id: UUID):
    return _approval(request, session, role, approval_id)


@router.post("/approvals/{approval_id}")
def sign(request: Request, session: Db, role: Role, approval_id: UUID, typed: Typed):
    try:
        approvals.decide(session, approval_id, DecisionCreate.model_validate(typed), role,
                         request.state.request_id)
    except (ValidationError, ApiError) as error:
        return _approval(request, session, role, approval_id,
                         getattr(error, "status_code", 422), form=typed, error=problem(error))
    return go(f"/ui/approvals/{approval_id}")


def _exception(request: Request, session: Db, role: str, status: int = 200, **values):
    return show(request, "new_exception.html", status, role=role, fields=EXCEPTION_FIELDS,
                policies=compliance.policy_ids(compliance.current(session)),
                assets=load_assets().values(), **values)


@router.get("/exceptions/new")
def exception_page(request: Request, session: Db, role: Role):
    return _exception(request, session, role)


@router.post("/exceptions/new")
def ask_exception(request: Request, session: Db, role: Role, typed: Typed):
    try:
        row = approvals.request_exception(session, ExceptionCreate.model_validate(typed), role,
                                          request.state.request_id)
    except (ValidationError, ApiError) as error:
        return _exception(request, session, role, 422, form=typed, error=problem(error))
    return go(f"/ui/approvals/{row.approval_id}")


@router.get("/methods")
def methods_page(request: Request, role: Role):
    return show(request, "methods.html", role=role, methods=METHODS.values(),
                patch_rule=ALL_RULES["verified_patch"])


@router.get("/audit")
def audit_page(request: Request, session: Db, role: Role):
    return show(request, "audit.html", role=role, rows=risk_register.list_audit(session, PAGE, 0))


def install_pages(app: FastAPI) -> None:
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    app.include_router(public)
    app.include_router(router)

    @app.exception_handler(auth.NeedsLogin)
    async def to_login(request: Request, _: auth.NeedsLogin):
        return go("/ui/login")

    @app.middleware("http")
    async def page_headers(request: Request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/ui"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; style-src 'self'; form-action 'self'; "
                "frame-ancestors 'none'; base-uri 'none'")
            response.headers["Cache-Control"] = "no-store"
        return response
