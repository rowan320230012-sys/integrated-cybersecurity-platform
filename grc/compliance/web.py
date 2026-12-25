"""The compliance screen. Runs on its own: no M01 server, no network.

Start:  python -m uvicorn grc.compliance.web:app --port 8004
"""
import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import quote, urlsplit

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from dotenv import load_dotenv
from fastapi.templating import Jinja2Templates
from starlette.middleware.trustedhost import TrustedHostMiddleware

from grc.compliance import analysis, ingest, inputs, llm, mapping, registry, store

load_dotenv(Path(__file__).resolve().parents[2] / ".env")  # same file as the other parts; it never enters Git
templates = Jinja2Templates(directory=Path(__file__).parent / "templates")


@asynccontextmanager
async def lifespan(app: FastAPI):
    store.init()
    yield


app = FastAPI(title="GRC Compliance (M08 + M09)", lifespan=lifespan)
# Only this computer may talk to the app by name (stops DNS rebinding). In Docker, compose adds
# the service name, so that the risk part can read /export.json.
app.add_middleware(TrustedHostMiddleware, allowed_hosts=[
    "127.0.0.1", "localhost", "testserver", *os.getenv("COMPLIANCE_EXTRA_HOSTS", "").split()])


@app.middleware("http")
async def same_origin_only(request: Request, call_next):
    """There is no login, so at least refuse form posts sent by other websites."""
    origin = request.headers.get("origin")
    if request.method == "POST" and origin and urlsplit(origin).netloc != request.headers.get("host"):
        return PlainTextResponse("cross-site request refused", status_code=403)
    return await call_next(request)


def page(request: Request, name: str, **data):
    return templates.TemplateResponse(request, name, {
        "cite": mapping.cite, "message": request.query_params.get("message", ""),
        "frameworks": store.frameworks(), "ai_on": bool(os.getenv("OLLAMA_MODEL")), **data})


def back(path: str, message: str):
    joiner = "&" if "?" in path else "?"
    return RedirectResponse(f"{path}{joiner}message={quote(message)}", status_code=303)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    rows = []
    for f in store.frameworks():
        items = store.clauses(framework=f)
        total = sum(len(c["facets"]) for c in items)
        open_gaps = sum(1 for g in analysis.gaps(f) if g["facet"])
        rows.append({"framework": f, "clauses": len(items), "requirements": total,
                     "met": total - open_gaps, "open": len(analysis.gaps(f))})
    return page(request, "dashboard.html", rows=rows, drift=analysis.drift(),
                conflicts=[c for c in analysis.conflicts() if c["review"]["status"] == "open"])


@app.get("/knowledge", response_class=HTMLResponse)
def knowledge(request: Request, q: str = "", framework: str = ""):
    found = store.search(q, 20) if q else store.clauses(framework=framework or None)
    return page(request, "knowledge.html", q=q, selected=framework, clauses=found, documents=store.documents())


@app.post("/upload")
def upload(framework: str = Form(""), file: UploadFile = File(...)):
    try:
        data = file.file.read(ingest.MAX_BYTES + 1)
        result = ingest.ingest(data, file.filename or "upload.pdf", framework)
    except ValueError as error:
        return back("/knowledge", f"Upload refused: {error}")
    return back(f"/knowledge?framework={quote(framework)}",
                f"Indexed {result['clauses']} clauses and {result['obligations']} obligations; "
                f"{result['unrecognised']} need a person to read them.")


@app.post("/documents/delete")
def delete_document(doc_id: str = Form(...)):
    try:
        store.delete_document(doc_id)
    except ValueError as error:
        return back("/knowledge", f"Not removed: {error}")
    return back("/knowledge", "Document removed.")


@app.get("/mappings", response_class=HTMLResponse)
def mappings_page(request: Request, a: str = "", b: str = "", relation: str = ""):
    chosen = a or "GDPR"
    other = b or ("EGYPT-PDPL" if chosen != "EGYPT-PDPL" else "GDPR")
    items = [m for m in mapping.mappings(chosen, other) if not relation or m["relation"] == relation]
    return page(request, "mappings.html", a=chosen, b=other, relation=relation, items=items,
                relations=mapping.RELATIONS, specific=mapping.framework_specific(), clauses=store.clauses())


@app.post("/review")
def review(item: str = Form(...), status: str = Form(...), reviewer: str = Form(""),
           note: str = Form(""), return_to: str = Form("/")):
    target = return_to if return_to.startswith(("/mappings", "/conflicts")) else "/"
    try:
        analysis.decide(item, status, reviewer, note)
    except ValueError as error:
        return back(target, f"Not saved: {error}")
    return back(target, "Decision saved.")


@app.post("/propose")
def propose(a_id: str = Form(...), b_id: str = Form(...)):
    model = llm.client()
    if not model:
        return back("/mappings", "AI is off. Set OLLAMA_MODEL to turn it on.")
    try:
        llm.propose_mapping(a_id, b_id, model)
    except Exception as error:  # model offline, bad JSON or a rejected proposal
        return back("/mappings", f"No proposal saved: {error}")
    a, b = store.clause(a_id), store.clause(b_id)
    return back(f"/mappings?a={quote(a['framework'])}&b={quote(b['framework'])}", "AI proposal saved for review.")


@app.get("/gaps", response_class=HTMLResponse)
def gaps_page(request: Request, framework: str = "PCI-DSS", a: str = "GDPR", b: str = "EGYPT-PDPL"):
    states = analysis.control_states()
    return page(request, "gaps.html", framework=framework, a=a, b=b, gaps=analysis.gaps(framework),
                beyond=analysis.beyond(a, b), statuses=["implemented", "partial", "missing"], drift=analysis.drift(),
                controls=[{**c, "state": states[c["control_id"]]} for c in analysis.controls()])


@app.post("/controls")
def change_control(control_id: str = Form(...), status: str = Form(...), reviewer: str = Form(""),
                   note: str = Form("")):
    try:
        analysis.set_control(control_id, status, reviewer, note)
    except ValueError as error:
        return back("/gaps", f"Not saved: {error}")
    return back("/gaps", f"{control_id} is now recorded as {status}.")


@app.get("/risk", response_class=HTMLResponse)
def risk_page(request: Request):
    risks, source = inputs.risks()
    states = analysis.control_states()
    linked = {c for r in risks for c in r["control_ids"]}
    return page(request, "risk.html", state=inputs.risk_state(), address=inputs.risk_address(), risks=risks,
                source=source, states=states, exceptions=inputs.policy_exceptions(),
                alone=[c for c in analysis.controls()
                       if states[c["control_id"]] != "implemented" and c["control_id"] not in linked])


@app.post("/risk")
def receive_risk(action: str = Form(...), file: UploadFile | None = File(None)):
    try:
        if action == "forget":
            store.forget_risk_export()
            return back("/risk", "Received data removed. The samples are used again.")
        if action == "upload":
            export = inputs.receive(file.file.read(inputs.MAX_BYTES + 1) if file else b"", "file")
        else:
            export = inputs.fetch_risk()
    except ValueError as error:
        return back("/risk", f"Not received: {error}")
    return back("/risk", f"Received {len(export.risks)} risks, {len(export.findings)} findings "
                         f"and {len(export.incidents)} incidents.")


@app.get("/policies", response_class=HTMLResponse)
def policies_page(request: Request):
    return page(request, "policies.html", policies=analysis.policies(), exceptions=inputs.policy_exceptions(),
                advice=analysis.policy_advice())


@app.get("/policies.md")
def policies_file():
    return PlainTextResponse(analysis.policies_markdown(), media_type="text/markdown; charset=utf-8")


@app.get("/ai", response_class=HTMLResponse)
def ai_page(request: Request):
    return page(request, "ai.html", models=registry.models(), fields=registry.FIELDS)


@app.post("/ai")
async def ai_save(request: Request):
    form = await request.form()
    try:
        registry.save(dict(form))
    except ValueError as error:
        return back("/ai", f"Not saved: {error}")
    return back("/ai", "Model saved.")


@app.get("/trace", response_class=HTMLResponse)
def trace_page(request: Request, control: str = "CTL-11"):
    return page(request, "trace.html", controls=analysis.controls(), trace=analysis.trace(control), selected=control)


@app.get("/conflicts", response_class=HTMLResponse)
def conflicts_page(request: Request):
    return page(request, "conflicts.html", conflicts=analysis.conflicts())


@app.get("/ask", response_class=HTMLResponse)
def ask_page(request: Request, q: str = ""):
    result, error = None, ""
    if q:
        try:
            result = llm.ask(q, llm.client())
        except Exception as problem:
            error = f"The local AI did not answer: {problem}"
    return page(request, "ask.html", q=q, result=result, error=error)


@app.get("/export.json")
def export():
    return JSONResponse(json.loads(json.dumps(analysis.export())),
                        headers={"Content-Disposition": 'attachment; filename="compliance_export.json"'})
