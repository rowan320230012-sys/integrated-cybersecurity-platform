import asyncio
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()  # must run before the imports below read the environment

from fastapi import Depends, FastAPI, Request
from fastapi.responses import FileResponse

from shared.database.db import init_db
from shared.routers import admin, assets, exercises, findings, incidents, timeline
from shared.services.asset_registry import load_assets, load_identities
from shared.services import meter
from shared.services.auth import current_role
from shared.services.errors import install_errors
from shared.services.notify import worker


@asynccontextmanager
async def lifespan(app: FastAPI):
    load_identities()  # also loads assets; fail at startup if the registry is broken
    init_db()
    url = os.getenv("GRC_URL")  # leave empty when there is no GRC service (standalone)
    task = asyncio.create_task(worker(url)) if url else None
    yield
    if task:
        task.cancel()


app = FastAPI(
    title="Integrated Cybersecurity Platform",
    description="Shared API for Red, Blue, and GRC teams",
    version="1.0.0",
    lifespan=lifespan,
)
install_errors(app)


@app.middleware("http")
async def meter_calls(request: Request, call_next):
    start = time.perf_counter()
    response = await call_next(request)
    meter.record(request.url.path, getattr(request.state, "role", None), response.status_code,
                 (time.perf_counter() - start) * 1000)
    return response


app.include_router(assets.router, dependencies=[Depends(current_role)])
app.include_router(exercises.router)
app.include_router(timeline.router)
app.include_router(findings.router)
app.include_router(incidents.router)
app.include_router(admin.router)


@app.get("/")
def home():
    return {"message": "Integrated Cybersecurity Platform is running!"}


@app.get("/api/v1/me", tags=["Admin"])
def me(role: str = Depends(current_role)):
    return {"role": role}


@app.get("/workspace", include_in_schema=False)
def workspace():
    return FileResponse(Path(__file__).parent / "shared" / "web" / "workspace.html")


@app.get("/health")
def health():
    return {"status": "ok"}
