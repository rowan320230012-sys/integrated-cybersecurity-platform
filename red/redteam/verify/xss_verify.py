"""
XSS verification (M04-02). Two backends, both deterministic, honestly labelled:

1. BrowserVerifier (PREFERRED, needs Playwright): loads the page in a real headless
   browser, exposes a binding window.__redbeacon(token); if our injected JS actually
   EXECUTES in the DOM it calls the binding with the beacon token. A recorded beacon is
   proof of real client-side execution — the gold standard. Used in the demo/report.

2. StaticExecVerifier (FALLBACK, no browser): confirms the beacon payload is reflected
   UNESCAPED and lands in an executable sink (inside <script> or an event-handler
   attribute) using the context inspector. This is a STATIC execution-context proof — it
   shows the payload would execute, not that a browser ran it. It is labelled as such in
   verification_method so no one mistakes it for a DOM callback. Used so the engine stays
   demonstrable and testable with no browser download.
"""

from __future__ import annotations

from ..agent.context_inspector import SinkContext, inspect
from .results import Evidence, VerificationResult

_EXECUTABLE_CONTEXTS = {
    SinkContext.HTML_TEXT,            # a raw <script> we injected lands here
    SinkContext.INLINE_JS_RAW,
    SinkContext.INLINE_JS_STRING,
    SinkContext.HTML_ATTR_DOUBLE,     # broke out into onerror=...
    SinkContext.HTML_ATTR_SINGLE,
    SinkContext.HTML_ATTR_UNQUOTED,
    SinkContext.URL_ATTR,
}


class StaticExecVerifier:
    method = "static execution-context confirmation (reflected unescaped in an executable sink)"

    def verify(self, response_text: str, beacon_token: str, request_desc: str,
               payload: str) -> VerificationResult:
        # 1. The beacon token must be reflected at all.
        if beacon_token not in response_text:
            return VerificationResult.unproven("beacon token not reflected")
        # 2. The EXACT payload must appear verbatim. If the app HTML-encoded <, >, " or ',
        #    the literal payload will NOT be present -> correctly rejected (that app is safe).
        if payload not in response_text:
            return VerificationResult.unproven(
                "beacon reflected but payload was escaped/sanitised (correctly NOT counted as XSS)"
            )
        # 3. Confirm the sink around the token is actually executable.
        reflections = inspect(response_text, beacon_token)
        executable = [r for r in reflections if r.context in _EXECUTABLE_CONTEXTS]
        if executable:
            ev = Evidence(
                request=request_desc,
                observation=f"payload reflected VERBATIM (unescaped) into executable sink "
                            f"{executable[0].context.value}; beacon '{beacon_token}' present",
                response_excerpt=executable[0].snippet,
            )
            return VerificationResult(True, self.method, [ev],
                                      detail="exact payload present unescaped in an executable context")
        return VerificationResult.unproven("payload reflected but not in an executable sink")


class BrowserVerifier:
    """Real DOM-execution proof via Playwright. Only used if Playwright is installed."""
    method = "headless-browser DOM execution callback (Playwright)"

    @staticmethod
    def available() -> bool:
        try:
            import playwright.sync_api  # noqa: F401
            return True
        except Exception:
            return False

    def verify_url(self, url: str, beacon_token: str) -> VerificationResult:
        try:
            from playwright.sync_api import sync_playwright
        except Exception:
            return VerificationResult.unproven("playwright not installed")

        hits: list[str] = []
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page()
            # the injected JS is expected to call window.__redbeacon(token)
            page.expose_function("__redbeacon", lambda t: hits.append(t))
            try:
                page.goto(url, wait_until="networkidle", timeout=8000)
                page.wait_for_timeout(500)
            finally:
                browser.close()
        if beacon_token in hits:
            ev = Evidence(
                request=f"GET {url}",
                observation=f"headless browser executed injected JS; window.__redbeacon('{beacon_token}') fired",
            )
            return VerificationResult(True, self.method, [ev],
                                      detail="real DOM execution observed")
        return VerificationResult.unproven("no DOM beacon fired in headless browser")
