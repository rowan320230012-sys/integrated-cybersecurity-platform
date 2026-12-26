"""API-02: exercise runs (M01-03)."""
from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from shared.database.db import ExerciseRun, get_session, utc_now
from shared.services.asset_registry import load_assets
from shared.services import auditlog
from shared.services.auth import current_role, require

router = APIRouter(prefix="/api/v1/exercises", tags=["API-02 Exercises"])


class RunCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=100)
    target_asset_ids: list[UUID] = Field(min_length=1)


class RunClose(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["completed"]


class Run(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    run_id: UUID
    name: str
    target_asset_ids: list[UUID]
    status: str
    started_at: str
    ended_at: str | None


def find(session: Session, run_id: UUID) -> ExerciseRun:
    run = session.get(ExerciseRun, str(run_id))
    if run is None:
        raise HTTPException(404, "Unknown run_id")
    return run


def audit(session: Session, request: Request, role: str, action: str, entity_id: str):
    auditlog.append(session, role, action, entity_id, request.state.request_id)


@router.post("", response_model=Run, status_code=201, dependencies=[Depends(auditlog.serialize_writes)])
def create_run(body: RunCreate, request: Request,
               role: str = Depends(require("red_operator", "admin")),
               session: Session = Depends(get_session)):
    unknown = [str(a) for a in body.target_asset_ids if a not in load_assets()]
    if unknown:
        raise HTTPException(422, f"Unknown asset_id: {', '.join(unknown)}")
    run = ExerciseRun(run_id=str(uuid4()), name=body.name, status="active",
                      target_asset_ids=[str(a) for a in body.target_asset_ids],
                      started_at=utc_now(), ended_at=None)
    session.add(run)
    audit(session, request, role, "exercise.create", run.run_id)
    session.commit()
    return run


@router.get("", response_model=list[Run], dependencies=[Depends(current_role)])
def list_runs(session: Session = Depends(get_session)):
    """All exercise runs, newest first."""
    return session.scalars(select(ExerciseRun).order_by(ExerciseRun.started_at.desc())).all()


@router.get("/{run_id}", response_model=Run, dependencies=[Depends(current_role)])
def get_run(run_id: UUID, session: Session = Depends(get_session)):
    return find(session, run_id)


@router.patch("/{run_id}", response_model=Run, dependencies=[Depends(auditlog.serialize_writes)])
def close_run(run_id: UUID, body: RunClose, request: Request,
              role: str = Depends(require("red_operator", "admin")),
              session: Session = Depends(get_session)):
    run = find(session, run_id)
    if run.status == "active":
        run.status, run.ended_at = body.status, utc_now()
        audit(session, request, role, "exercise.close", run.run_id)
        session.commit()
    return run
