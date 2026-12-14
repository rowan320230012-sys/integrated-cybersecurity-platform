from contextlib import asynccontextmanager

from dotenv import load_dotenv

load_dotenv()  # must run before the imports below read the environment

from fastapi import Depends, FastAPI

from shared.database.db import init_db
from shared.routers import admin, assets, exercises, findings, incidents, timeline
from shared.services.asset_registry import load_assets
from shared.services.auth import current_role
from shared.services.errors import install_errors


@asynccontextmanager
async def lifespan(app: FastAPI):
    load_assets()  # fail at startup if the registry is broken
    init_db()
    yield


app = FastAPI(
    title="Integrated Cybersecurity Platform",
    description="Shared API for Red, Blue, and GRC teams",
    version="1.0.0",
    lifespan=lifespan,
)
install_errors(app)
app.include_router(assets.router, dependencies=[Depends(current_role)])
app.include_router(exercises.router)
app.include_router(timeline.router)
app.include_router(findings.router)
app.include_router(incidents.router)
app.include_router(admin.router)


@app.get("/")
def home():
    return {"message": "Integrated Cybersecurity Platform is running!"}


@app.get("/health")
def health():
    return {"status": "ok"}
