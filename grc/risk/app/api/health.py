"""Is the service up, and is its database reachable and migrated?"""
from fastapi import APIRouter, Request

from grc.risk.app.db import revision
from shared.services.errors import ApiError

router = APIRouter(tags=["Health"])


@router.get("/health")
def health(request: Request):
    engine = request.app.state.engine
    if problem := revision.problem(engine):
        raise ApiError(503, "DATABASE_NOT_READY", problem)
    return {"status": "ok", "database": engine.dialect.name, "revision": revision.needed()}
