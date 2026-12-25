"""M12 endpoints: business services, recovery, vendors, breach clocks, CSIRT and reviews."""
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, File, Form, Request, Response, UploadFile
from fastapi.exceptions import RequestValidationError
from pydantic import ValidationError

from grc.risk.app.api.risks import Db, Limit, Offset, allowed
from grc.risk.app.domain import breach, recovery
from grc.risk.app.domain.report import Report, to_pdf
from grc.risk.app.domain.sla import Terms
from grc.risk.app.schemas import resilience as schema
from grc.risk.app.services import aar, breaches, continuity, reports, vendors

router = APIRouter(prefix="/api/v1", dependencies=[Depends(allowed)])
Role = Annotated[str, Depends(allowed)]
RECOVERY, VENDORS, BREACHES, REVIEWS = ["Recovery"], ["Vendors"], ["Breach clocks"], ["Reviews"]


def pdf(report: Report, name: str) -> Response:
    return Response(to_pdf(report), media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="{name}.pdf"'})


# --- Business services and recovery ---

@router.post("/business-services", status_code=201, response_model=schema.ServiceRead,
             tags=RECOVERY)
def create_service(data: schema.ServiceCreate, request: Request, session: Db, role: Role):
    return continuity.view_service(session, continuity.create_service(
        session, data, role, request.state.request_id))


@router.get("/business-services", response_model=list[schema.ServiceRead], tags=RECOVERY)
def list_services(session: Db):
    return continuity.list_services(session)


@router.post("/business-services/{service_id}/retire", response_model=schema.ServiceRead,
             tags=RECOVERY)
def retire_service(service_id: UUID, request: Request, session: Db, role: Role):
    return continuity.view_service(session, continuity.retire_service(
        session, service_id, role, request.state.request_id))


@router.get("/criticality", response_model=list[schema.AssetCriticality], tags=RECOVERY)
def criticality(session: Db):
    """The tier of every asset, raised to the tier of whatever needs it."""
    return continuity.criticality(session)


@router.post("/recovery-plans", status_code=201, response_model=schema.PlanRead, tags=RECOVERY)
def create_plan(data: schema.PlanCreate, request: Request, session: Db, role: Role):
    """An invalid plan is saved and marked INVALID. `result.checks` says why."""
    return continuity.view_plan(session, continuity.create_plan(
        session, data, role, request.state.request_id))


@router.get("/recovery-plans", response_model=list[schema.PlanRead], tags=RECOVERY)
def list_plans(session: Db):
    return continuity.list_plans(session)


@router.get("/recovery-plans/{asset_id}", response_model=list[schema.PlanRead], tags=RECOVERY)
def plan_history(asset_id: UUID, session: Db, limit: Limit = 50, offset: Offset = 0):
    return continuity.plan_history(session, asset_id, limit, offset)


@router.post("/recovery/recommend", status_code=201, response_model=schema.SiteRead,
             tags=RECOVERY)
def recommend(data: schema.SiteRequest, request: Request, session: Db, role: Role):
    """The cheapest site that meets MTD, RPO and the budget, or "No feasible site"."""
    return continuity.review_sites(session, data, role, request.state.request_id)


@router.get("/recovery/rules", tags=RECOVERY)
def recovery_rules():
    """Document names, site types and their sources, for the forms."""
    return recovery.RULES


@router.get("/recovery/recommendations", response_model=list[schema.SiteRead], tags=RECOVERY)
def list_recommendations(session: Db, asset_id: UUID | None = None, limit: Limit = 50,
                         offset: Offset = 0):
    return continuity.list_site_reviews(session, asset_id, limit, offset)


# --- Vendors ---

@router.post("/vendors", status_code=201, response_model=schema.VendorRead, tags=VENDORS)
def create_vendor(data: schema.VendorCreate, request: Request, session: Db, role: Role):
    return vendors.view(session, vendors.create(session, data, role, request.state.request_id))


@router.get("/vendors", response_model=list[schema.VendorRead], tags=VENDORS)
def list_vendors(session: Db):
    return vendors.list_vendors(session)


@router.get("/vendors/{vendor_id}", response_model=schema.VendorRead, tags=VENDORS)
def get_vendor(vendor_id: UUID, session: Db):
    return vendors.view(session, vendors.get(session, vendor_id))


@router.post("/vendors/{vendor_id}/retire", response_model=schema.VendorRead, tags=VENDORS)
def retire_vendor(vendor_id: UUID, request: Request, session: Db, role: Role):
    return vendors.view(session, vendors.retire(session, vendor_id, role,
                                                request.state.request_id))


@router.post("/vendors/{vendor_id}/sla", status_code=201, response_model=schema.VendorRead,
             tags=VENDORS)
def add_sla(vendor_id: UUID, data: schema.SlaCreate, request: Request, session: Db, role: Role):
    """The contract text is scanned; the typed terms are compared with the BIA."""
    vendors.add_sla(session, vendor_id, data, role, request.state.request_id)
    return vendors.view(session, vendors.get(session, vendor_id))


@router.post("/vendors/{vendor_id}/sla/file", status_code=201, response_model=schema.VendorRead,
             tags=VENDORS)
def upload_sla(vendor_id: UUID, request: Request, session: Db, role: Role,
               file: Annotated[UploadFile, File(description=".txt or .pdf with real text")],
               terms: Annotated[str, Form(description="The same `terms` as JSON text")]):
    try:
        data = schema.SlaCreate(source_name=file.filename, terms=Terms.model_validate_json(terms),
                                text=vendors.read_file(file.filename or "",
                                                       file.file.read(vendors.MAX_BYTES + 1)))
    except ValidationError as error:
        raise RequestValidationError(error.errors(include_context=False)) from None
    return add_sla(vendor_id, data, request, session, role)


@router.post("/vendors/{vendor_id}/measurements", status_code=201,
             response_model=schema.MeasurementRead, tags=VENDORS)
def add_measurement(vendor_id: UUID, data: schema.MeasurementCreate, request: Request,
                    session: Db, role: Role):
    return vendors.add_measurement(session, vendor_id, data, role, request.state.request_id)


# --- Breach clocks and CSIRT ---

@router.get("/breach-rules", response_model=breach.Rules, tags=BREACHES)
def breach_rules():
    """Every duty with its article. The deadlines come from here and nowhere else."""
    return breach.RULES


@router.post("/breaches", status_code=201, response_model=schema.BreachRead, tags=BREACHES)
def open_case(data: schema.BreachCreate, request: Request, session: Db, role: Role):
    return breaches.view(session, breaches.create(session, data, role, request.state.request_id))


@router.post("/incidents/{incident_id}/breach-clocks", status_code=201,
             response_model=schema.BreachRead, tags=BREACHES)
def open_incident_case(incident_id: UUID, data: schema.IncidentBreachCreate, request: Request,
                       session: Db, role: Role):
    case = breaches.create_for_incident(session, incident_id, data, role,
                                        request.state.request_id)
    return breaches.view(session, case)


@router.get("/breaches", response_model=list[schema.BreachRead], tags=BREACHES)
def list_cases(session: Db, limit: Limit = 50, offset: Offset = 0):
    return breaches.list_cases(session, limit, offset)


@router.get("/breaches/{case_id}", response_model=schema.BreachRead, tags=BREACHES)
def get_case(case_id: UUID, session: Db):
    return breaches.view(session, breaches.get(session, case_id))


@router.post("/breaches/{case_id}/assessment", response_model=schema.BreachRead, tags=BREACHES)
def assess_case(case_id: UUID, data: schema.BreachAssessment, request: Request, session: Db,
                role: Role):
    return breaches.view(session, breaches.assess(session, case_id, data, role,
                                                  request.state.request_id))


@router.post("/breaches/{case_id}/notices", response_model=schema.BreachRead, tags=BREACHES)
def record_notice(case_id: UUID, data: schema.NoticeCreate, request: Request, session: Db,
                  role: Role):
    """Records a notice that a person already sent. Nothing is sent from here."""
    return breaches.view(session, breaches.notify(session, case_id, data, role,
                                                  request.state.request_id))


@router.post("/breaches/{case_id}/close", response_model=schema.BreachRead, tags=BREACHES)
def close_case(case_id: UUID, data: schema.CaseClose, request: Request, session: Db, role: Role):
    return breaches.view(session, breaches.close(session, case_id, data, role,
                                                 request.state.request_id))


@router.get("/csirt", response_model=schema.CsirtRead, tags=BREACHES)
def csirt(session: Db):
    return breaches.csirt(session)


@router.put("/csirt/{csirt_role}", response_model=schema.CsirtRead, tags=BREACHES)
def assign(csirt_role: schema.CsirtRole, data: schema.CsirtAssign, request: Request, session: Db,
           role: Role):
    return breaches.assign(session, csirt_role, data, role, request.state.request_id)


# --- After-Action Reviews and reports ---

@router.post("/incidents/{incident_id}/aar", status_code=201, response_model=schema.ReviewRead,
             tags=REVIEWS)
def create_review(incident_id: UUID, data: schema.ReviewCreate, request: Request, session: Db,
                  role: Role):
    return aar.view(session, aar.create(session, incident_id, data, role,
                                        request.state.request_id))


@router.get("/aars", response_model=list[schema.ReviewRead], tags=REVIEWS)
def list_reviews(session: Db, incident_id: UUID | None = None, limit: Limit = 50,
                 offset: Offset = 0):
    return aar.list_reviews(session, limit, offset, incident_id)


@router.get("/aars/{aar_id}", response_model=schema.ReviewRead, tags=REVIEWS)
def get_review(aar_id: UUID, session: Db):
    return aar.view(session, aar.get(session, aar_id))


@router.post("/aars/{aar_id}/sign", response_model=schema.ReviewRead, tags=REVIEWS)
def sign_review(aar_id: UUID, data: schema.ReviewSign, request: Request, session: Db, role: Role):
    return aar.view(session, aar.sign(session, aar_id, data, role, request.state.request_id))


@router.get("/aars/{aar_id}/report.json", response_model=Report, tags=REVIEWS)
def review_json(aar_id: UUID, session: Db):
    return reports.after_action(session, aar_id)


@router.get("/aars/{aar_id}/report.pdf", response_class=Response, tags=REVIEWS,
            responses={200: {"content": {"application/pdf": {}}}})
def review_pdf(aar_id: UUID, session: Db):
    return pdf(reports.after_action(session, aar_id), f"aar-{aar_id}")


@router.get("/response-times", response_model=schema.MeanTimes, tags=REVIEWS)
def response_times(session: Db):
    """Mean MTTD, MTTC and MTTR over every stored incident."""
    return aar.mean_times(session)


@router.get("/reports/continuity.json", response_model=Report, tags=REVIEWS)
def continuity_json(session: Db):
    return reports.resilience(session)


@router.get("/reports/continuity.pdf", response_class=Response, tags=REVIEWS,
            responses={200: {"content": {"application/pdf": {}}}})
def continuity_pdf(session: Db):
    return pdf(reports.resilience(session), "continuity")
