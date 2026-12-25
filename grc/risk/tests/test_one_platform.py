"""Both GRC parts at one address: the real compliance app runs behind our service."""
import socket
import threading
import time

import pytest
import uvicorn
from fastapi.testclient import TestClient

from grc.risk.app.web import compliance_screens
from grc.risk.tests.test_compliance_link import CISO, FINDING, RISK

UI = {"X-GRC-UI": "1"}
HERE = {"Origin": "http://testserver"}


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@pytest.fixture
def run():
    """Start an app on a real port, as in Docker."""
    servers = []

    def start(app, port):
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        servers.append((server, thread))
        end = time.monotonic() + 20
        while not server.started:
            assert time.monotonic() < end and thread.is_alive(), "the server did not start"
            time.sleep(0.02)
    yield start
    for server, thread in servers:
        server.should_exit = True
        thread.join(10)


@pytest.fixture
def platform(client, run, tmp_path, monkeypatch):
    """A signed-in browser. Skipped if only our part is here."""
    web = pytest.importorskip("grc.compliance.web")
    monkeypatch.setenv("COMPLIANCE_DB", str(tmp_path / "compliance.db"))
    monkeypatch.delenv("OLLAMA_MODEL", raising=False)
    risk_port, compliance_port = free_port(), free_port()
    monkeypatch.setenv("RISK_URL", f"http://127.0.0.1:{risk_port}")
    monkeypatch.setenv("COMPLIANCE_URL", f"http://127.0.0.1:{compliance_port}")
    run(client.app, risk_port)
    run(web.app, compliance_port)
    browser = TestClient(client.app)
    browser.post("/api/v1/session", json={"key": "test-grc"}, headers=UI)
    return browser


PAGES = ["", "/knowledge", "/mappings", "/gaps", "/policies", "/trace", "/conflicts", "/ai", "/risk", "/ask"]


def test_every_compliance_page_opens_with_links_that_stay_here(platform):
    for path in PAGES:
        page = platform.get(f"/compliance{path}")
        assert page.status_code == 200 and "<h1>" in page.text, path
        for start in ('href="/', 'action="/'):
            assert page.text.count(start) == page.text.count(f"{start}compliance/"), path
        policy = page.headers["content-security-policy"]
        assert "frame-ancestors 'self'" in policy and "script-src" not in policy
    found = platform.get("/compliance/knowledge?q=breach").text
    assert 'value="breach"' in found and 'target="_blank" rel="noopener noreferrer" href="http' in found
    assert platform.get("/compliance/export.json").json()["controls"]
    assert platform.get("/compliance/nothing-here").status_code == 404


def test_a_change_is_saved_in_the_compliance_part(platform):
    form = {"control_id": "CTL-01", "status": "partial", "reviewer": "Demo reviewer", "note": "Synthetic"}
    page = platform.post("/compliance/controls", data=form, headers=HERE)
    assert page.url.path == "/compliance/gaps" and "CTL-01 is now recorded as partial" in page.text
    page = platform.post("/compliance/upload", data={"framework": "X"}, headers=HERE,
                         files={"file": ("x.pdf", b"not a pdf", "application/pdf")})
    assert "Upload refused" in page.text


def test_only_a_signed_in_person_from_our_own_page(platform, monkeypatch):
    form = {"control_id": "CTL-01", "status": "missing", "reviewer": "x", "note": "x"}
    for headers in ({}, {"Origin": "http://evil.example"}, {"Origin": "null"}):
        assert platform.post("/compliance/controls", data=form, headers=headers).status_code == 403
    monkeypatch.setattr(compliance_screens, "BODY_MAX", 10)
    assert platform.post("/compliance/controls", data=form, headers=HERE).status_code == 413
    stranger = TestClient(platform.app)
    assert stranger.get("/compliance/gaps").status_code == 401
    assert stranger.post("/compliance/controls", data=form, headers=HERE).status_code == 401
    assert stranger.get("/compliance/gaps", headers=CISO).status_code == 401  # a browser page, not an API


def test_one_button_updates_both_parts(platform):
    risk = platform.post("/api/v1/risks", json=RISK, headers=UI).json()["risk_id"]
    platform.post("/webhooks/finding", json=FINDING, headers={"X-API-Key": "test-webhook"})
    assert platform.post("/api/v1/compliance/sync").status_code == 403
    assert platform.post("/api/v1/compliance/sync", headers=UI).status_code == 201
    assert RISK["title"] in platform.get("/compliance/risk").text
    now = platform.get("/api/v1/compliance").json()
    assert next(c for c in now["controls"] if c["control_id"] == "CTL-11")["state"] == "drifted"
    platform.post(f"/api/v1/risks/{risk}/controls", json={"control_id": "CTL-11"}, headers=UI)
    platform.post("/api/v1/compliance/sync", headers=UI)
    assert RISK["title"] in platform.get("/compliance/trace?control=CTL-11").text


def test_a_refused_key_is_said_and_nothing_is_stored(platform, monkeypatch):
    monkeypatch.setenv("RISK_URL", "http://127.0.0.1:9")
    reply = platform.post("/api/v1/compliance/sync", headers=UI)
    assert reply.status_code == 502 and "does not answer" in reply.json()["error"]["message"]
    assert platform.get("/api/v1/compliance").status_code == 404


@pytest.mark.parametrize("url, status", [("", 409), ("file:///c:/windows/win.ini", 409), ("off", 502)])
def test_risk_works_without_the_other_part(client, monkeypatch, url, status):
    monkeypatch.setenv("COMPLIANCE_URL", f"http://127.0.0.1:{free_port()}" if url == "off" else url)
    browser = TestClient(client.app)
    browser.post("/api/v1/session", json={"key": "test-grc"}, headers=UI)
    page = browser.get("/compliance/gaps")
    assert page.status_code == status and 'role="alert"' in page.text
    assert browser.post("/api/v1/compliance/sync", headers=UI).status_code == status
    assert browser.get("/api/v1/risks").status_code == 200
