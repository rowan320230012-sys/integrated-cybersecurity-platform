"""
Tests for the UNSEEN-target capability (M02-05 generalisation):

  * the crawler discovers injectable params on an app it was never configured for
  * GenericWebModule exploits & VERIFIES them (XSS + SQLi) with no hard-coded routes
  * a safely-encoded parameter yields NO finding (anti-hallucination: no false positives)
  * the PayLite-tuned modules do NOT find these injection vulns (so the generic engine,
    not a thin per-app wrapper, is what found them)

Everything binds to 127.0.0.1 only (inside the hard-coded allowlist); no external network.
"""

import threading
import uuid

import pytest
from flask import Flask, request
from werkzeug.serving import make_server

from redteam.agent.planner import RedEngine
from redteam.agent.session import SessionMemory
from redteam.agent.governor import RateGovernor
from redteam.attacks.base import AttackContext
from redteam.attacks.generic_web import GenericWebModule
from redteam.config import default_config
from redteam.inputs.asset_loader import Asset
from redteam.recon.crawler import discover
from redteam.transport.http_client import Transport
from lab.unseen_app.app import UnseenLabServer


def _asset(base_url=None):
    return Asset(asset_id=str(uuid.uuid4()), hostname="unseen", type="web_app",
                 criticality_tier=2, ip_or_url=base_url,
                 applicable_standards=("OWASP-TOP-10",))


@pytest.fixture(scope="module")
def unseen_result():
    engine = RedEngine()
    with UnseenLabServer() as lab:
        result = engine.run_against(_asset(), override_base_url=lab.base_url,
                                    modules=[GenericWebModule()])
    return result


# ---- discovery -------------------------------------------------------------
def test_crawler_discovers_params_with_no_hardcoded_routes():
    with UnseenLabServer() as lab:
        mem = SessionMemory(run_id="t")
        tx = Transport(run_id="t", governor=RateGovernor(default_config().governor), memory=mem)
        ctx = AttackContext(transport=tx, asset=_asset(lab.base_url),
                            base_url=lab.base_url, memory=mem)
        points = discover(ctx)
    keys = {(p.method, p.path, p.param) for p in points}
    assert ("GET", "/catalog", "keyword") in keys
    assert ("GET", "/article", "id") in keys
    assert ("POST", "/contact", "message") in keys
    assert ("POST", "/contact", "email") in keys   # discovered even though it's safe


# ---- exploitation + verification ------------------------------------------
def test_generic_finds_xss_and_sqli_on_unseen_app(unseen_result):
    titles = [f.title for f in unseen_result.findings]
    cwes = {f.cwe for f in unseen_result.findings}
    assert "CWE-79" in cwes and "CWE-89" in cwes
    assert any("/catalog" in t and "XSS" in t for t in titles)
    assert any("/catalog" in t and "SQL injection" in t for t in titles)
    assert any("/article" in t and "SQL injection" in t for t in titles)
    assert any("/contact" in t and "XSS" in t for t in titles)


def test_every_unseen_finding_is_verified(unseen_result):
    assert len(unseen_result.findings) >= 4
    assert all(f.verified for f in unseen_result.findings)
    assert unseen_result.rejected == []


def test_safe_param_not_flagged(unseen_result):
    # the 'email' field is HTML-escaped on the server -> must never be reported
    assert not any("email" in f.title for f in unseen_result.findings)


# ---- no false positives on a benign, correctly-encoded app ----------------
def _benign_server():
    app = Flask(__name__)

    @app.get("/")
    def home():
        return '<a href="/q?term=hi">search</a>'

    @app.get("/q")
    def q():
        term = request.args.get("term", "")
        safe = (term.replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#39;"))
        # parameterised query + escaped reflection -> not injectable, not XSS
        return f"<p>You searched: {safe}</p>"

    srv = make_server("127.0.0.1", 0, app, threaded=True)
    return srv


def test_benign_app_yields_no_findings():
    srv = _benign_server()
    host, port = srv.server_address
    base = f"http://{host}:{port}"
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        result = RedEngine().run_against(_asset(), override_base_url=base,
                                         modules=[GenericWebModule()])
    finally:
        srv.shutdown()
    assert result.findings == []
    assert result.rejected == []


# ---- the generic engine is what found them (not a PayLite wrapper) ---------
def test_paylite_tuned_modules_do_not_find_the_injection_vulns():
    engine = RedEngine()
    with UnseenLabServer() as lab:
        tuned = engine.run_against(_asset(), override_base_url=lab.base_url)
    # tuned web modules target PayLite's own paths; they must not report injection here
    assert not any(f.cwe in ("CWE-79", "CWE-89") for f in tuned.findings)
