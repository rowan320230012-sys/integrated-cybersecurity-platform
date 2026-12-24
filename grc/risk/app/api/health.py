"""Is the service up, and is its database reachable and migrated?"""
from fastapi import APIRouter, Request
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from shared.services.errors import ApiError

router = APIRouter(tags=["Health"])


@router.get("/health")
def health(request: Request):
    engine = request.app.state.engine
    try:
        with engine.connect() as connection:
            revision = connection.scalar(text("SELECT version_num FROM alembic_version"))
    except SQLAlchemyError:
        revision = None
    if revision is None:
        raise ApiError(503, "DATABASE_NOT_READY", "Database is unreachable or not migrated")
    return {"status": "ok", "database": engine.dialect.name, "revision": revision}
