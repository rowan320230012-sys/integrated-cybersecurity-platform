"""Safeguards and the budget optimizer (M11-02)."""
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request

from grc.risk.app.api.risks import Db, Limit, Offset, allowed
from grc.risk.app.schemas.optimizer import (OptimizationRead, OptimizeRequest, SafeguardCreate,
                                            SafeguardRead)
from grc.risk.app.services import optimizer

router = APIRouter(prefix="/api/v1", tags=["Optimizer"], dependencies=[Depends(allowed)])
Role = Annotated[str, Depends(allowed)]


@router.post("/safeguards", status_code=201, response_model=SafeguardRead)
def create_safeguard(data: SafeguardCreate, request: Request, session: Db, role: Role):
    """The reply shows the estimated level of each risk before and after."""
    return optimizer.view(session, optimizer.create(session, data, role, request.state.request_id))


@router.get("/safeguards", response_model=list[SafeguardRead])
def list_safeguards(session: Db, include_retired: bool = False):
    return optimizer.list_safeguards(session, include_retired)


@router.post("/safeguards/{safeguard_id}/retire", response_model=SafeguardRead)
def retire_safeguard(safeguard_id: UUID, request: Request, session: Db, role: Role):
    row = optimizer.retire(session, safeguard_id, role, request.state.request_id)
    return optimizer.view(session, row)


@router.post("/treatments/optimize", status_code=201, response_model=OptimizationRead)
def optimize(data: OptimizeRequest, request: Request, session: Db, role: Role):
    """The plan with the most risk reduction within the budget, and why. Advice only."""
    return optimizer.run(session, data, role, request.state.request_id)


@router.get("/optimizations", response_model=list[OptimizationRead])
def list_runs(session: Db, limit: Limit = 50, offset: Offset = 0):
    return optimizer.list_runs(session, limit, offset)


@router.get("/optimizations/{optimization_id}", response_model=OptimizationRead)
def get_run(optimization_id: UUID, session: Db):
    return optimizer.get_run(session, optimization_id)
