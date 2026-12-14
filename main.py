from contextlib import asynccontextmanager

from fastapi import FastAPI

from shared.routers import assets
from shared.services.asset_registry import load_assets


@asynccontextmanager
async def lifespan(app: FastAPI):
    load_assets()  # fail at startup if the registry is broken
    yield


app = FastAPI(
    title="Integrated Cybersecurity Platform",
    description="Shared API for Red, Blue, and GRC teams",
    version="1.0.0",
    lifespan=lifespan,
)
app.include_router(assets.router)


@app.get("/")
def home():
    return {"message": "Integrated Cybersecurity Platform is running!"}


@app.get("/health")
def health():
    return {"status": "ok"}
