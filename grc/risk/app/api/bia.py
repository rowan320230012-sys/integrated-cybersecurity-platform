"""Business impact analysis endpoints (M12-01)."""
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request

from grc.risk.app.api.risks import Db, Limit, Offset, allowed
from grc.risk.app.schemas.bia import BiaCreate, BiaCurrent, BiaRead
from grc.risk.app.services import bia

router = APIRouter(prefix="/api/v1/bia", tags=["BIA"], dependencies=[Depends(allowed)])


@router.post("/assess", status_code=201, response_model=BiaRead)
def assess(data: BiaCreate, request: Request, session: Db,
           role: Annotated[str, Depends(allowed)]):
    """Refused with RECOVERY_EXCEEDS_MTD if RTO + WRT is more than MTD."""
    return bia.assess(session, data, role, request.state.request_id)


@router.get("", response_model=list[BiaCurrent])
def current(session: Db):
    return bia.current(session)


@router.get("/{asset_id}/history", response_model=list[BiaRead])
def history(asset_id: UUID, session: Db, limit: Limit = 50, offset: Offset = 0):
    return bia.history(session, asset_id, limit, offset)
