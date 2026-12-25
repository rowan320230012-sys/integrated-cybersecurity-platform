"""The compliance screen: controls and gaps read from the other GRC part."""
from typing import Annotated

from fastapi import APIRouter, File, Request, UploadFile
from fastapi.responses import Response

from grc.risk.app.api.risks import Db
from grc.risk.app.ingestion import compliance as source
from grc.risk.app.services import compliance, risk_register
from grc.risk.app.web.pages import PAGE, Role, go, problem, show
from shared.services.errors import ApiError

router = APIRouter(prefix="/ui/compliance", include_in_schema=False)


def _page(request: Request, session: Db, role: str, status: int = 200, **values):
    return show(request, "compliance.html", status, role=role, now=compliance.current(session),
                address=source.address(),
                titles={r.risk_id: r.title for r in risk_register.list_risks(session, None, PAGE, 0)},
                **values)


@router.get("")
def compliance_page(request: Request, session: Db, role: Role):
    return _page(request, session, role)


@router.get("/risk_export.json")
def download(session: Db, role: Role):
    """The same file that the compliance part reads directly, to carry by hand."""
    return Response(compliance.handover(session).model_dump_json(by_alias=True, indent=1),
                    media_type="application/json",
                    headers={"Content-Disposition": 'attachment; filename="risk_export.json"'})


@router.post("/refresh")
def refresh(request: Request, session: Db, role: Role):
    try:
        compliance.store(session, source.fetch(), "service", role, request.state.request_id)
    except ApiError as error:
        return _page(request, session, role, error.status_code, error=problem(error))
    return go("/ui/compliance")


@router.post("/file")
def upload(request: Request, session: Db, role: Role,
           file: Annotated[UploadFile | None, File()] = None):
    try:
        data = file.file.read(source.MAX_BYTES + 1) if file else b""
        compliance.store(session, source.parse(data), "file", role, request.state.request_id)
    except ApiError as error:
        return _page(request, session, role, error.status_code, error=problem(error))
    return go("/ui/compliance")
