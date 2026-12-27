"""
M02-05 (generalisation) — UNSEEN-target endpoint & parameter discovery.

The web attack modules (web_xss, web_sqli, ...) are tuned to the PayLite lab's own routes.
To prove the engine is NOT a thin wrapper around one known application (a thing the CNC 418
handout explicitly warns against — the agent must handle an *unseen target*), this crawler
lets it attack a web app it has never seen: starting from nothing but a base URL, it crawls
same-origin pages, extracts injectable parameters from links (query strings) and from HTML
forms (GET/POST inputs), and hands them to the generic probing module. No route is hard-coded.

Every fetch goes through the allowlist-enforced Transport, so discovery is sandboxed exactly
like every other request (loopback / lab subnet only). The crawl is bounded (a page budget
plus the global RateGovernor), so it stops cleanly instead of looping.
"""

from __future__ import annotations

from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlsplit

from ..agent.governor import StepBudgetExceeded


@dataclass(frozen=True)
class InjectionPoint:
    method: str                       # "GET" | "POST"
    url: str                          # absolute endpoint URL, WITHOUT the tested query string
    param: str                        # the parameter name to inject into
    where: str                        # "query" | "form"
    others: tuple[tuple[str, str], ...] = ()   # benign defaults for the OTHER params (hashable)

    @property
    def path(self) -> str:
        return urlsplit(self.url).path or "/"

    def key(self) -> tuple:
        return (self.method, self.path, self.param, self.where)

    def describe(self) -> str:
        return f"{self.method} {self.path}?{self.param}=" if self.where == "query" \
            else f"{self.method} {self.path} (form field '{self.param}')"


class _Harvester(HTMLParser):
    """Pulls <a href> links and <form> + input/textarea/select field names out of a page."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.forms: list[dict] = []
        self._cur: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self._cur = {"action": a.get("action", ""),
                         "method": (a.get("method") or "get").strip().lower(),
                         "fields": []}
        elif tag in ("input", "textarea", "select"):
            name = a.get("name")
            typ = a.get("type", "").lower()
            if name and typ not in ("submit", "button", "reset", "hidden", "file", "image",
                                    "checkbox", "radio") and self._cur is not None:
                if name not in self._cur["fields"]:
                    self._cur["fields"].append(name)

    # HTML void/self-closing elements route here in XHTML-style markup.
    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        if tag == "form" and self._cur is not None:
            self.forms.append(self._cur)
            self._cur = None


def _same_origin(a: str, b: str) -> bool:
    sa, sb = urlsplit(a), urlsplit(b)
    return (sa.scheme, sa.netloc) == (sb.scheme, sb.netloc)


def discover(ctx, max_pages: int = 12, max_points: int = 24) -> list[InjectionPoint]:
    """Crawl the target starting at its base URL and return a de-duplicated list of
    injectable parameters (query params from links, fields from forms). Route-agnostic."""
    base = ctx.base_url.rstrip("/") or ctx.base_url
    root = base + "/"
    seen_pages: set[str] = set()
    queue: list[str] = [root]
    points: dict[tuple, InjectionPoint] = {}
    pages = 0

    def add(p: InjectionPoint) -> None:
        if len(points) < max_points:
            points.setdefault(p.key(), p)

    while queue and pages < max_pages and len(points) < max_points:
        page_url = queue.pop(0)
        norm = page_url.split("#", 1)[0]
        if norm in seen_pages or not _same_origin(norm, root):
            continue
        seen_pages.add(norm)
        try:
            r = ctx.transport.get(page_url, stage="recon")
        except StepBudgetExceeded:
            break
        pages += 1
        if r.blocked or not r.text:
            continue

        h = _Harvester()
        try:
            h.feed(r.text)
        except Exception:
            pass

        # --- links -> query-param injection points (+ pages to keep crawling) ---
        for href in h.links:
            absu = urljoin(page_url, href)
            if not _same_origin(absu, root):
                continue
            split = urlsplit(absu)
            endpoint = f"{split.scheme}://{split.netloc}{split.path}"
            qs = parse_qsl(split.query, keep_blank_values=True)
            if qs:
                for name, _val in qs:
                    others = tuple((k, v) for k, v in qs if k != name)
                    add(InjectionPoint("GET", endpoint, name, "query", others))
            page_only = endpoint if not qs else absu
            if page_only not in seen_pages:
                queue.append(page_only)

        # --- forms -> field injection points ---
        for form in h.forms:
            action = urljoin(page_url, form["action"] or page_url)
            if not _same_origin(action, root):
                continue
            method = "POST" if form["method"] == "post" else "GET"
            split = urlsplit(action)
            endpoint = f"{split.scheme}://{split.netloc}{split.path}"
            fields = form["fields"]
            for name in fields:
                others = tuple((k, "test") for k in fields if k != name)
                add(InjectionPoint(method, endpoint, name, "form", others))

    found = list(points.values())
    for p in found:
        ctx.memory.add_endpoint(p.method, p.url, note=f"discovered injection point: {p.param}")
    ctx.memory.note(
        f"crawler discovered {len(found)} injection point(s) over {pages} page(s): "
        + "; ".join(sorted({p.describe() for p in found}))
    )
    return found
