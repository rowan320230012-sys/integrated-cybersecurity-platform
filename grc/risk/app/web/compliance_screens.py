"""The screens of the compliance part (M08, M09) inside ours: one address and one sign-in.

Its own code is not changed or imported. We pass a signed-in person's request on to COMPLIANCE_URL
and only correct the links in the answer. That part still runs alone on its own port.
"""
import re
from html import escape
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from urllib.parse import parse_qs, urlsplit

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, Response

from grc.risk.app.ingestion.compliance import address
from grc.risk.app.web import auth
from grc.risk.app.web.frontend import folder
from shared.services.errors import ApiError

router = APIRouter(prefix="/compliance", include_in_schema=False)
BODY_MAX = 11 * 1024 * 1024  # that part takes files up to 10 MB
ANSWER_MAX = 20 * 1024 * 1024
SECONDS = 60
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; font-src 'self'; "
                               "img-src 'self' data:; form-action 'self'; frame-ancestors 'self'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"}

# Our colours, and no second menu: ours already lists these pages.
STYLE = """
body{font:15px/1.5 "IBM Plex Sans","Segoe UI",system-ui,sans-serif;background:#f1f4f5;color:#14252b}
body>nav{display:none}main{max-width:none;margin:0;padding:2px}
h1{font-size:1.6rem;font-weight:600;margin:0 0 1rem}h2{font-size:1.05rem;font-weight:600}h3{font-size:.95rem}
a{color:#08535a}small{color:#52646b}
th,td{border:0;border-bottom:1px solid #d8e0e2;padding:.55rem .7rem}th{background:#fff;color:#52646b;font-weight:500}
table,.card{border:1px solid #d8e0e2;border-radius:8px}
input,select,button{border:1px solid #9fb1b6;border-radius:6px;padding:.4rem .7rem;background:#fff;max-width:100%}
button{cursor:pointer;font-weight:500}button:hover{border-color:#0c6b72;color:#08535a}
:focus-visible{outline:3px solid #e09a1f;outline-offset:2px}
.tag{border-radius:4px;font-weight:600}
@media(max-width:820px){table{display:block;overflow-x:auto}.two{grid-template-columns:1fr}}
"""


def _style() -> str:
    fonts = "".join(
        f'@font-face{{font-family:"IBM Plex Sans";font-weight:{weight};src:url(/app/assets/{file.name})}}'
        for weight in (400, 500, 600)
        for file in sorted((folder() / "assets").glob(f"ibm-plex-sans-latin-{weight}-normal-*.woff2")))
    return f"<style>{fonts}{STYLE}</style></head>"


def _message(status: int, title: str, text: str) -> HTMLResponse:
    return HTMLResponse(f'<!doctype html><html lang="en"><head><title>{escape(title)}</title>{_style()}'
                        f'<body><main><h1>{escape(title)}</h1><p role="alert">{escape(text)}</p></main></body></html>',
                        status, headers=HEADERS)


def call(method: str, path: str, body: bytes = b"", content_type: str = "") -> tuple[int, dict, bytes]:
    """One request to the configured address. Redirects are returned, never followed."""
    base = address()
    if base is None:
        raise ApiError(409, "COMPLIANCE_NOT_CONFIGURED", "COMPLIANCE_URL is not set, so the two parts are not connected")
    to = urlsplit(base)
    if to.scheme not in ("http", "https") or not to.hostname:
        raise ApiError(409, "COMPLIANCE_NOT_CONFIGURED", "COMPLIANCE_URL must be a web address")
    connection = (HTTPSConnection if to.scheme == "https" else HTTPConnection)(to.netloc, timeout=SECONDS)
    try:
        connection.request(method, f"{to.path}{path}", body or None,
                           {"Content-Type": content_type} if content_type else {})
        reply = connection.getresponse()
        data = reply.read(ANSWER_MAX + 1)
        if len(data) > ANSWER_MAX:
            raise ApiError(502, "COMPLIANCE_UNAVAILABLE", "The compliance part sent too much")
        return reply.status, {k.lower(): v for k, v in reply.getheaders()}, data
    except (OSError, HTTPException, ValueError):
        raise ApiError(502, "COMPLIANCE_UNAVAILABLE", "The compliance part does not answer. Check that it is running. "
                       "The risk pages still work") from None
    finally:
        connection.close()


def give_our_data() -> None:
    """Ask the compliance part to read our file now, the same as the button on its own screen."""
    status, headers, _ = call("POST", "/risk", b"action=fetch", "application/x-www-form-urlencoded")
    said = parse_qs(urlsplit(headers.get("location", "")).query).get("message", [""])[0]
    if status != 303 or not said.startswith("Received"):
        raise ApiError(502, "COMPLIANCE_UNAVAILABLE",
                       f"The compliance part did not take our data. {said or f'It answered with status {status}'}")


def _links(page: bytes) -> bytes:
    page = re.sub(rb'(\s(?:href|action)=")/(?!/)', rb"\1/compliance/", page)
    page = re.sub(rb'<a href="(?=https?:)', b'<a target="_blank" rel="noopener noreferrer" href="', page)
    return page.replace(b"</head>", _style().encode(), 1)


@router.api_route("", methods=["GET"])
@router.api_route("/{path:path}", methods=["GET", "POST"])
async def screen(request: Request, path: str = ""):
    try:
        auth.signed_in_role(request)
    except auth.NeedsLogin:
        return _message(401, "Not signed in", "Open the GRC platform and sign in.")
    body = b""
    if request.method == "POST":
        # Its forms cannot add our header, so the browser's own Origin must be this address.
        if urlsplit(request.headers.get("origin", "")).netloc != request.headers.get("host"):
            return _message(403, "Refused", "This form was sent from another website.")
        async for part in request.stream():
            body += part
            if len(body) > BODY_MAX:
                return _message(413, "File too large", "Files can have up to 10 MB.")
    where = request.scope["raw_path"].decode("ascii", "replace").split("?")[0].removeprefix("/compliance") or "/"
    if request.url.query:
        where += f"?{request.url.query}"
    try:
        status, headers, data = await run_in_threadpool(
            call, request.method, where, body, request.headers.get("content-type", ""))
    except ApiError as error:
        return _message(error.status_code, "Compliance pages are not available", error.detail)
    kept = {**HEADERS, "Content-Type": headers.get("content-type", "application/octet-stream")}
    if "content-disposition" in headers:
        kept["Content-Disposition"] = headers["content-disposition"]
    if (to := headers.get("location", "")).startswith("/") and not to.startswith("//"):
        kept["Location"] = f"/compliance{to}"
    if kept["Content-Type"].startswith("text/html"):
        data = _links(data)
    return Response(data, status, headers=kept)
