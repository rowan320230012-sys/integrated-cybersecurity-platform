"""One error shape for every endpoint, plus a request_id on every response."""
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException

CODES = {401: "UNAUTHORIZED", 403: "FORBIDDEN", 404: "NOT_FOUND",
         409: "CONFLICT", 422: "VALIDATION_ERROR", 429: "TOO_MANY_REQUESTS"}


class ApiError(HTTPException):
    """An error with its own code, e.g. UNVERIFIED_FINDING."""

    def __init__(self, status: int, code: str, message: str, details: list | None = None):
        super().__init__(status, message)
        self.code, self.details = code, details


def error(request: Request, status: int, message: str, details: list | None = None,
          code: str | None = None):
    return JSONResponse(status_code=status, content={
        "error": {"code": code or CODES.get(status, "ERROR"), "message": message,
                  "details": details or []},
        "request_id": request.state.request_id,
    })


def install_errors(app: FastAPI) -> None:
    @app.middleware("http")
    async def add_request_id(request: Request, call_next):
        request.state.request_id = str(uuid4())
        response = await call_next(request)
        response.headers["X-Request-ID"] = request.state.request_id
        return response

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException):
        return error(request, exc.status_code, str(exc.detail),
                     getattr(exc, "details", None), getattr(exc, "code", None))

    @app.exception_handler(RequestValidationError)
    async def invalid_input(request: Request, exc: RequestValidationError):
        details = [{"field": ".".join(str(p) for p in e["loc"]), "problem": e["msg"]}
                   for e in exc.errors()]
        return error(request, 422, "Request failed validation", details)
