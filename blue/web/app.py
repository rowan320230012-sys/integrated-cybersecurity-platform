"""Routes and sign-in of the Blue Team application. Its own address, its own database, no part of GRC."""
import json
import os
import secrets
import threading
import time
from argparse import ArgumentTypeError
from pathlib import Path
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, HTTPException, Path as InPath, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, StrictInt
from starlette.middleware.trustedhost import TrustedHostMiddleware

from blue.cli import utc_offset
from blue.schema import LogSource, Provenance
from blue.web.service import SEVERITIES, Problem, Service
from shared.services.auth import current_role

STATIC = Path(__file__).with_name("static")
COOKIE, HOURS = "blue_session", 8
MAX_UPLOAD = 20 * 1024 * 1024
ROLES = ("soc_analyst", "admin")
SAFE = {"Content-Security-Policy": "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; "
                                   "base-uri 'none'; form-action 'self'",
        "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"}
Text = Annotated[str, Field(max_length=1000)]


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SignIn(Body):
    name: str = Field(min_length=2, max_length=60, pattern=r"\S")
    key: str = Field(min_length=1, max_length=500)


class AlertChange(Body):
    status: Literal["new", "reviewing", "dismissed"]
    note: Text = ""


class IncidentChange(Body):
    status: Literal["open", "investigating", "resolved", "false_positive"]
    note: Text = ""


class Decision(Body):
    approve: bool
    reason: Text = ""


class SettingsChange(Body):
    rules: dict[str, StrictInt | list[str]] | None = None
    ml_threshold: float | None = Field(None, ge=0.05, le=0.95)


class Sessions:
    """Random tokens in memory. A restart signs everybody out."""

    def __init__(self):
        self.open: dict[str, tuple[float, dict]] = {}
        self.failures: dict[str, list[float]] = {"browser": [], "script": []}
        self.lock = threading.Lock()

    def check(self, key: str, kind: str) -> str:
        """The role of a key. After five wrong keys in a minute nobody is let in; a script that repeats an old key
        does not lock out the browser."""
        with self.lock:
            moment = time.monotonic()
            recent = self.failures[kind] = [t for t in self.failures[kind] if moment - t < 60]
            if len(recent) >= 5:
                raise HTTPException(429, "Too many wrong keys. Wait one minute.")
            try:
                role = current_role(key)
            except HTTPException:
                role = None
            if role is None or (kind == "browser" and role not in ROLES):
                recent.append(moment)
                raise HTTPException(401, "This access key cannot open the Blue Team application.")
            return role

    def sign_in(self, data: SignIn) -> tuple[str, dict]:
        role = self.check(data.key, "browser")
        with self.lock:
            moment = time.monotonic()
            self.open = {t: s for t, s in self.open.items() if s[0] > moment}
            token = secrets.token_urlsafe(32)
            self.open[token] = (moment + HOURS * 3600, {"role": role, "name": data.name.strip()})
            return token, self.open[token][1]

    def who(self, token: str | None) -> dict | None:
        ends, who = self.open.get(token or "", (0, None))
        return who if ends > time.monotonic() else None


def create_app(folder: Path | None = None) -> FastAPI:
    folder = folder or Path(os.getenv("BLUE_DATA_DIR") or "blue_output/web")
    service = Service(folder, os.getenv("BLUE_SHARED_API_URL", ""), os.getenv("BLUE_API_KEY", ""))
    sessions, store = Sessions(), service.store
    # The usual /docs page loads its design from the internet, so it is off.
    app = FastAPI(title="Blue Team", docs_url=None, redoc_url=None)
    app.state.service = service
    hosts = ["127.0.0.1", "localhost", "testserver", *filter(None, os.getenv("BLUE_EXTRA_HOSTS", "").split(","))]
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=hosts)

    @app.middleware("http")
    async def headers(request: Request, call_next):
        # A page of another site cannot add this header, so it cannot use the cookie to change something.
        if request.method not in ("GET", "HEAD") and request.headers.get("X-Blue-UI") != "1":
            response = JSONResponse({"detail": "Header X-Blue-UI is missing"}, 403)
        else:
            response = await call_next(request)
        response.headers.update(SAFE)
        response.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api") else "no-cache"
        return response

    @app.exception_handler(Problem)
    async def problem(request: Request, error: Problem):
        return JSONResponse({"detail": error.text}, error.status)

    def user(request: Request) -> dict:
        """The browser's cookie, or for scripts the same X-API-Key as in the shared API."""
        if who := sessions.who(request.cookies.get(COOKIE)):
            return who
        if key := request.headers.get("X-API-Key"):
            role = sessions.check(key, "script")
            if role not in ROLES:
                raise HTTPException(403, f"Role {role} is not allowed to do this")
            return {"role": role, "name": "script"}
        raise HTTPException(401, "Sign in first")

    User = Annotated[dict, Depends(user)]
    Number = Annotated[int, InPath(ge=1, le=2**63 - 1)]     # the largest number that SQLite can compare
    Page, Size = Annotated[int, Query(ge=1, le=100_000)], Annotated[int, Query(ge=1, le=200)]

    def page(table: str, columns: str, order: str, number: int, size: int, filters: dict[str, object],
             search: str = "", fields: tuple[str, ...] = (), extra: str = "") -> dict:
        """One page of a table. Names come from the code below; what the user typed is always a parameter."""
        where, values = [extra] if extra else [], []
        for name, value in filters.items():
            if value not in (None, ""):
                where.append(name)
                values.append(value)
        if search.strip():
            text = search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            where.append("(" + " OR ".join(f"{f} LIKE ? ESCAPE '\\'" for f in fields) + ")")
            values += [f"%{text}%"] * len(fields)
        clause = f" WHERE {' AND '.join(where)}" if where else ""
        with store.lock:
            return {"total": store.count(f"SELECT count(*) FROM {table}{clause}", *values), "page": number,
                    "size": size, "items": store.all(
                        f"SELECT {columns} FROM {table}{clause} ORDER BY {order} LIMIT ? OFFSET ?",
                        *values, size, (number - 1) * size)}

    # --- sign-in ---

    @app.post("/api/session")
    def sign_in(data: SignIn, response: Response):
        token, who = sessions.sign_in(data)
        response.set_cookie(COOKIE, token, httponly=True, samesite="strict", max_age=HOURS * 3600)
        return who

    @app.get("/api/session")
    def session(who: User):
        return who

    @app.delete("/api/session", status_code=204)
    def sign_out(request: Request, response: Response):
        sessions.open.pop(request.cookies.get(COOKIE, ""), None)
        response.delete_cookie(COOKIE)

    # --- collection ---

    @app.get("/api/overview")
    def overview(who: User):
        return service.overview()

    @app.get("/api/collectors")
    def collectors(who: User):
        return {"collectors": service.collectors(), "imports": [
            {**row, "errors": json.loads(row["errors"])} for row in store.all(
                "SELECT id, at, source, name, provenance, events, bad, skipped, errors FROM imports ORDER BY id DESC")]}

    @app.post("/api/collectors/samples", status_code=201)
    def samples(who: User):
        return service.add_samples(who)

    @app.post("/api/collectors/{source}", status_code=201)
    async def upload(source: LogSource, request: Request, who: User, provenance: Provenance,
                     name: Annotated[str, Query(min_length=1, max_length=200)],
                     year: Annotated[int | None, Query(ge=2000, le=2100)] = None, offset: str = "", asset: str = ""):
        """The body is the log file as it is."""
        data = bytearray()
        async for part in request.stream():
            data += part
            if len(data) > MAX_UPLOAD:
                raise HTTPException(413, "The file is larger than 20 MB")
        try:
            zone = utc_offset(offset) if offset else None
        except ArgumentTypeError as problem:
            raise HTTPException(422, f"Time zone: {problem}") from None
        return await run_in_threadpool(service.add_logs, who, bytes(data), source, name, provenance, year, zone,
                                       asset or None)

    @app.get("/api/events")
    def events(who: User, page_number: Page = 1, size: Size = 25, search: Annotated[str, Query(max_length=200)] = "",
               source: LogSource | None = None, event_type: str = "", provenance: Provenance | None = None,
               day: str = ""):
        result = page("events", "id, timestamp_utc, source, provenance, event_type, hostname, src_ip, dst_ip, user, "
                      "process, mitre_hint, attributes", "timestamp_utc DESC, id DESC", page_number, size,
                      {"source = ?": source and source.value, "event_type = ?": event_type,
                       "provenance = ?": provenance and provenance.value, "substr(timestamp_utc, 1, 10) = ?": day},
                      search, ("hostname", "src_ip", "dst_ip", "user", "process", "raw_log"))
        for row in result["items"]:
            row["attributes"] = json.loads(row["attributes"])
        return result

    @app.get("/api/events/{number}")
    def event(number: Number, who: User):
        row = store.one("SELECT e.*, i.name AS file, i.at AS collected_at FROM events e JOIN imports i "
                        "ON i.id = e.import_id WHERE e.id = ?", number)
        if row is None:
            raise HTTPException(404, "This event does not exist")
        return {**row, "attributes": json.loads(row["attributes"])}

    # --- detection ---

    @app.get("/api/alerts")
    def alerts(who: User, page_number: Page = 1, size: Size = 25, search: Annotated[str, Query(max_length=200)] = "",
               severity: str = "", status: str = "", detector: str = "", alert_type: str = "",
               provenance: Provenance | None = None):
        order = "CASE severity " + " ".join(f"WHEN '{s}' THEN {n}" for n, s in enumerate(SEVERITIES)) + " END"
        return page("alerts", "id, alert_type, detector, technique, severity, hostname, tier, src_ip, score, "
                    "first_event_at, detected_at, provenance, status, note, current", f"{order}, detected_at DESC",
                    page_number, size, {"severity = ?": severity, "status = ?": status, "detector = ?": detector,
                                        "alert_type = ?": alert_type,
                                        "provenance = ?": provenance and provenance.value},
                    search, ("alert_type", "technique", "hostname", "src_ip"))

    @app.get("/api/alerts/{key}")
    def alert(key: str, who: User):
        return service.alert(key)

    @app.patch("/api/alerts/{key}")
    def change_alert(key: str, data: AlertChange, who: User):
        service.review_alert(who, key, data.status, data.note)
        return service.alert(key)

    @app.post("/api/alerts/{key}/incident", status_code=201)
    def open_incident(key: str, who: User):
        return {"id": service.open_incident(who, key)}

    @app.get("/api/rules")
    def rules(who: User):
        return service.rules()

    # --- model ---

    @app.get("/api/anomalies")
    def anomalies(who: User, page_number: Page = 1, size: Size = 25,
                  search: Annotated[str, Query(max_length=200)] = "", only: bool = False):
        result = page("windows", "id, src_ip, window_start, provenance, score", "score DESC, window_start", page_number,
                      size, {"score >= ?": service.threshold() if only else None}, search, ("src_ip",))
        for row in result["items"]:
            row["over"] = row["score"] >= service.threshold()
        return {**result, "trained": service.trained is not None, "threshold": service.threshold()}

    @app.get("/api/anomalies/{number}")
    def anomaly(number: Number, who: User):
        return service.window(number)

    @app.get("/api/model")
    def model(who: User):
        return {"info": service.trained.info if service.trained else None, "problem": service.model_problem,
                "threshold": service.threshold()}

    @app.post("/api/model", status_code=201)
    def train(who: User):
        service.train(who)
        return model(who)

    # --- incidents ---

    @app.get("/api/incidents")
    def incidents(who: User, page_number: Page = 1, size: Size = 25,
                  search: Annotated[str, Query(max_length=200)] = "", severity: str = "", status: str = ""):
        result = page("incidents", "id, created_at, status, severity, hostname, note, data, sent_data, sent_at",
                      "created_at DESC", page_number, size, {"severity = ?": severity, "status = ?": status},
                      search, ("id", "hostname", "data"))
        for row in result["items"]:
            row["sync"] = service._sync(row["data"], row.pop("sent_data"))
            data = json.loads(row.pop("data"))
            row |= {n: data[n] for n in ("alert_type", "mitre_attack_id", "containment", "detected_at", "confidence")}
        return result

    @app.get("/api/incidents/{key}")
    def incident(key: str, who: User):
        return service.incident(key)

    @app.patch("/api/incidents/{key}")
    def move(key: str, data: IncidentChange, who: User):
        service.move_incident(who, key, data.status, data.note)
        return service.incident(key)

    @app.post("/api/incidents/{key}/send")
    def send(key: str, who: User):
        return {"result": service.send_incident(who, key)}

    @app.get("/api/requests")
    def requests(who: User, status: str = ""):
        rows = [vars(r) for r in service.responder.requests.values() if status in ("", r.status)]
        return sorted(rows, key=lambda r: (r["status"] != "pending_approval", r["at"]))

    @app.post("/api/requests/{key}/decision")
    def decide(key: str, data: Decision, who: User):
        return vars(service.decide(who, key, data.approve, data.reason))

    @app.get("/api/evidence")
    def evidence(who: User, page_number: Page = 1, size: Size = 25,
                 search: Annotated[str, Query(max_length=200)] = "", incident_id: str = ""):
        rows = [r for r in service.evidence(incident_id or None)
                if search.lower() in f"{r['raw_log']} {r['incident_id']} {r['source']}".lower()]
        start = (page_number - 1) * size
        return {"total": len(rows), "page": page_number, "size": size, "items": rows[start:start + size],
                "changed": sum(not r["intact"] for r in rows)}

    # --- system ---

    @app.get("/api/health")
    def health(who: User):
        return service.health()

    @app.get("/api/audit")
    def audit(who: User, page_number: Page = 1, size: Size = 25):
        return page("audit", "at, role, name, action, target, detail", "id DESC", page_number, size, {})

    @app.get("/api/settings")
    def settings(who: User):
        return service.settings()

    @app.patch("/api/settings")
    def change_settings(data: SettingsChange, who: User):
        service.change_settings(who, data.rules, data.ml_threshold)
        return service.settings()

    @app.get("/health")
    def alive():
        return {"status": "ok"}

    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.get("/", include_in_schema=False)
    def home():
        return FileResponse(STATIC / "index.html")

    return app

