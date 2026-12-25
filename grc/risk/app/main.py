"""GRC risk service (Member 5). Runs alone and never calls the M01 server.
It reads the compliance part only when a person asks for it and COMPLIANCE_URL is set."""
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from sqlalchemy import create_engine
from sqlalchemy.exc import DBAPIError

from grc.risk.app.api import (bia, compliance, findings, health, incidents, optimizer, resilience, risks,
                               session, threat_models, treatments)
from grc.risk.app.config import database_url
from grc.risk.app.db import revision
from grc.risk.app.ingestion.fixtures import load_assets
from grc.risk.app.web import compliance_pages, compliance_screens, dashboard_page, resilience_pages
from grc.risk.app.web.frontend import install_frontend
from grc.risk.app.web.pages import install_pages
from shared.services.errors import error, install_errors


def create_app(url: str | None = None) -> FastAPI:
    engine = create_engine(url or database_url(), pool_pre_ping=True)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        load_assets()  # fail at startup if the registry is broken
        if problem := revision.problem(engine):
            logging.getLogger("uvicorn.error").warning(problem)
        yield
        engine.dispose()

    app = FastAPI(title="GRC Risk Management", version="0.16.0", lifespan=lifespan,
                  description="M10, M11, M12: risk register, six risk methods, "
                              "STRIDE and SPOF, Red findings, containments and patches, BIA, "
                              "treatments, budget optimizer, CISO approvals, "
                              "recovery plans, vendor SLAs, breach clocks, after-action reviews, link to M08 and M09.")
    app.state.engine = engine
    install_errors(app)

    @app.exception_handler(DBAPIError)
    async def database_error(request: Request, exc: DBAPIError):
        """Say what to do if the database is old or gone. Any other error stays a 500."""
        if problem := revision.problem(engine):
            return error(request, 503, problem, code="DATABASE_NOT_READY")
        raise exc

    app.include_router(health.router)
    app.include_router(session.router)
    app.include_router(risks.router)
    app.include_router(threat_models.router)
    app.include_router(findings.router)
    app.include_router(findings.webhooks)
    app.include_router(incidents.router)
    app.include_router(incidents.webhooks)
    app.include_router(bia.router)
    app.include_router(treatments.router)
    app.include_router(optimizer.router)
    app.include_router(resilience.router)
    app.include_router(compliance.router)
    app.include_router(compliance.evidence)
    app.include_router(dashboard_page.router)
    app.include_router(resilience_pages.router)
    app.include_router(compliance_pages.router)
    app.include_router(compliance_screens.router)
    install_pages(app)
    install_frontend(app)
    return app


app = create_app()
