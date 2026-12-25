"""The first screen after sign-in."""
from fastapi import APIRouter, Request

from grc.risk.app.api.risks import Db
from grc.risk.app.services import dashboard, risk_register
from grc.risk.app.web.pages import Role, show

router = APIRouter(prefix="/ui", include_in_schema=False)


@router.get("/dashboard")
def dashboard_page(request: Request, session: Db, role: Role):
    return show(request, "dashboard.html", role=role, d=dashboard.read(session), refresh=10,
                recent=risk_register.list_audit(session, 8, 0))
