"""Serves the built React screens (frontend/dist) under /app. Without a build, /ui still works."""
import os
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from grc.risk.app.config import RISK_ROOT


def folder() -> Path:
    return Path(os.getenv("GRC_FRONTEND_DIR") or RISK_ROOT / "frontend" / "dist")


def built() -> bool:
    return (folder() / "index.html").is_file()


def install_frontend(app: FastAPI) -> None:
    if (folder() / "assets").is_dir():
        app.mount("/app/assets", StaticFiles(directory=folder() / "assets"), name="app-assets")

    @app.get("/app", include_in_schema=False)
    def without_slash():
        return RedirectResponse("/app/", 307)

    @app.get("/app/{path:path}", include_in_schema=False)
    def screen(path: str):
        """Every address gets the same page; the page itself shows the right screen."""
        if not built():
            raise HTTPException(404, "The React screens are not built. See grc/risk/README.md, "
                                     "or use /ui/dashboard")
        if path == "favicon.svg":
            return FileResponse(folder() / path)
        return FileResponse(folder() / "index.html", headers={"Cache-Control": "no-cache"})

    @app.middleware("http")
    async def app_headers(request: Request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/app"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
                "img-src 'self' data:; connect-src 'self'; frame-src 'self'; form-action 'self'; "
                "frame-ancestors 'none'; base-uri 'none'")
            response.headers["X-Content-Type-Options"] = "nosniff"
            if request.url.path.startswith("/app/assets/") and response.status_code == 200:
                # The file name changes with its content.
                response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        return response
