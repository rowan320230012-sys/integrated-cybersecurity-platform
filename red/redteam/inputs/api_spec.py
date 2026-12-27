"""
M02-05 (part) — ingest an API surface description so the mobile/API tester discovers what
to attack instead of hard-coding endpoints.

Two sources are supported, both offline-friendly:

  * an OpenAPI 3.x document (served at /openapi.json, or a local file), and
  * a captured-traffic HAR-style JSON (what a mobile app's proxy capture looks like).

Both are parsed into a flat list of ApiEndpoint(method, path, params, tags). The mobile
module then drives BOLA / weak-JWT / debug-exposure probes against the DISCOVERED endpoints.
This is pure parsing — it never decides a vulnerability exists (that stays with verify/).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit


@dataclass(frozen=True)
class ApiEndpoint:
    method: str                       # "GET", "POST", ...
    path: str                         # "/api/orders/{id}"
    params: tuple[str, ...] = ()      # parameter names (path/query)
    tags: tuple[str, ...] = ()

    @property
    def is_templated(self) -> bool:
        """True if the path has an {id}-style template segment (prime BOLA/IDOR target)."""
        return "{" in self.path

    def concrete(self, value) -> str:
        """Fill the FIRST template segment with `value` (e.g. an object id to test BOLA)."""
        return re.sub(r"\{[^}]+\}", str(value), self.path, count=1)


def parse_openapi(doc: dict) -> list[ApiEndpoint]:
    """Parse an OpenAPI 3.x dict into endpoints."""
    out: list[ApiEndpoint] = []
    paths = (doc or {}).get("paths", {}) or {}
    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        for method, op in item.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete"):
                continue
            op = op or {}
            params = tuple(
                p.get("name") for p in op.get("parameters", []) if isinstance(p, dict) and p.get("name")
            )
            tags = tuple(op.get("tags", []) or ())
            out.append(ApiEndpoint(method.upper(), path, params, tags))
    return out


def parse_har(doc: dict) -> list[ApiEndpoint]:
    """Parse a HAR-style capture ({"log": {"entries": [{"request": {...}}]}}) into endpoints,
    de-duplicating by (method, path) and templating numeric id segments to {id}."""
    seen: set[tuple[str, str]] = set()
    out: list[ApiEndpoint] = []
    entries = (((doc or {}).get("log") or {}).get("entries")) or []
    for e in entries:
        req = (e or {}).get("request") or {}
        method = str(req.get("method", "GET")).upper()
        url = req.get("url", "")
        path = urlsplit(url).path or url
        # collapse /api/orders/2 -> /api/orders/{id} so it reads as a templated resource
        templated = re.sub(r"/\d+(?=/|$)", "/{id}", path)
        key = (method, templated)
        if key in seen:
            continue
        seen.add(key)
        query = tuple(q.get("name") for q in req.get("queryString", []) if q.get("name"))
        out.append(ApiEndpoint(method, templated, query))
    return out


def load_api_spec(path: str | Path) -> list[ApiEndpoint]:
    """Load endpoints from a local OpenAPI or HAR JSON file (standalone / offline use)."""
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if "openapi" in doc or "swagger" in doc:
        return parse_openapi(doc)
    if "log" in doc:
        return parse_har(doc)
    raise ValueError(f"{path}: not a recognised OpenAPI or HAR document")


def discover_from_response(text: str) -> list[ApiEndpoint]:
    """Best-effort: parse a response body that may be an OpenAPI or HAR document."""
    try:
        doc = json.loads(text)
    except Exception:
        return []
    if not isinstance(doc, dict):
        return []
    if "openapi" in doc or "swagger" in doc:
        return parse_openapi(doc)
    if "log" in doc:
        return parse_har(doc)
    return []
