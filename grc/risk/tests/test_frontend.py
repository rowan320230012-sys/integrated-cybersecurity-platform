"""The React screens: sign-in with a cookie, who may change data, and serving the built files."""
import pytest
from fastapi.testclient import TestClient

from grc.risk.app.main import create_app
from grc.risk.app.web import auth
from grc.risk.tests.test_risks_api import BODY
from grc.risk.tests.test_treatments import SOON

UI = {"X-GRC-UI": "1"}
CISO = {"X-API-Key": "test-grc"}


@pytest.fixture
def browser(client):
    """A browser without an API key header: only the cookie counts."""
    return TestClient(client.app)


def sign_in(browser, key="test-grc"):
    return browser.post("/api/v1/session", json={"key": key}, headers=UI)


def test_sign_in_gives_a_cookie_that_scripts_cannot_read(browser):
    assert browser.get("/api/v1/session").status_code == 401
    reply = sign_in(browser)
    assert (reply.status_code, reply.json()) == (200, {"role": "ciso"})
    cookie = reply.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "test-grc" not in cookie
    assert browser.get("/api/v1/session").json() == {"role": "ciso"}
    assert browser.get("/api/v1/risks").status_code == 200


@pytest.mark.parametrize("key", ["wrong", "test-red", "test-blue"])
def test_other_keys_cannot_sign_in(browser, key):
    assert sign_in(browser, key).status_code == 401
    assert browser.get("/api/v1/risks").status_code == 401


def test_a_foreign_page_cannot_change_data_with_the_cookie(browser):
    assert browser.post("/api/v1/session", json={"key": "test-grc"}).status_code == 403
    sign_in(browser)
    assert browser.post("/api/v1/risks", json=BODY).status_code == 403
    assert browser.post("/api/v1/risks", json=BODY, headers=UI).status_code == 201


def test_the_header_alone_opens_nothing(browser):
    assert browser.get("/api/v1/risks", headers=UI).status_code == 401
    assert browser.post("/api/v1/risks", json=BODY, headers=UI).status_code == 401


def test_a_key_is_checked_even_when_a_cookie_is_there(browser):
    sign_in(browser)
    assert browser.get("/api/v1/risks", headers={"X-API-Key": "wrong"}).status_code == 401


def test_sign_out_and_end_of_session(browser, monkeypatch):
    sign_in(browser)
    assert browser.delete("/api/v1/session", headers=UI).status_code == 204
    assert browser.get("/api/v1/risks").status_code == 401
    sign_in(browser)
    monkeypatch.setattr(auth.time, "monotonic", lambda now=auth.time.monotonic(): now + 10**6)
    assert browser.get("/api/v1/risks").status_code == 401


def test_webhooks_do_not_accept_the_cookie(browser):
    sign_in(browser, "test-admin")
    assert browser.post("/webhooks/incident", json={}, headers=UI).status_code == 401


def test_only_the_ciso_decides_from_the_browser(browser):
    sign_in(browser, "test-admin")
    risk_id = browser.post("/api/v1/risks", json=BODY, headers=UI).json()["risk_id"]
    browser.post(f"/api/v1/risks/{risk_id}/recalculate", headers=UI, json={
        "method": "cramm", "rationale": "Synthetic",
        "inputs": {"asset_value": 5, "threat": "high", "vulnerability": "low"}})
    approval = browser.post(f"/api/v1/risks/{risk_id}/treatments", headers=UI, json={
        "strategy": "accept", "reason": "Synthetic", "valid_until": SOON}).json()
    path = f"/api/v1/approvals/{approval['approval_id']}/decision"
    decision = {"decision": "APPROVED", "approver_name": "Demo CISO", "rationale": "Synthetic"}
    assert browser.post(path, json=decision, headers=UI).status_code == 403
    sign_in(browser)
    assert browser.post(path, json=decision, headers=UI).status_code == 200


def test_every_treatment_in_one_list(client):
    ids = [client.post("/api/v1/risks", json=BODY, headers=CISO).json()["risk_id"]
           for _ in range(2)]
    for risk_id in ids:
        assert client.post(f"/api/v1/risks/{risk_id}/treatments", headers=CISO, json={
            "strategy": "mitigate", "safeguard": "Synthetic", "responsible": "Demo owner",
            "due_date": SOON, "cost": 5}).status_code == 201
    rows = client.get("/api/v1/treatments", headers=CISO).json()
    assert {row["risk_id"] for row in rows} == set(ids) and len(rows) == 2
    page = client.get("/api/v1/treatments?limit=1&offset=1", headers=CISO).json()
    assert page == rows[1:]
    assert client.get("/api/v1/treatments", headers={"X-API-Key": "test-red"}).status_code == 403


def test_the_forms_can_read_their_rules(client):
    rules = client.get("/api/v1/recovery/rules", headers=CISO).json()
    assert "contacts" in rules["documents"] and "hot" in rules["sites"]
    methods = client.get("/api/v1/methodologies", headers=CISO).json()
    fields = {m["id"]: m["safeguard_fields"] for m in methods}
    assert "impact" in fields["nist_sp_800_30"] and all(fields.values())


@pytest.fixture
def screens(tmp_path, monkeypatch):
    (tmp_path / "assets").mkdir()
    (tmp_path / "assets" / "index-abc.js").write_text("1")
    (tmp_path / "index.html").write_text("<title>GRC</title>")
    (tmp_path / "favicon.svg").write_text("<svg/>")
    monkeypatch.setenv("GRC_FRONTEND_DIR", str(tmp_path))
    return TestClient(create_app("sqlite://"), follow_redirects=False)


def test_the_built_screens_are_served_with_strict_headers(screens):
    for path in ("/app/", "/app/risks/any-id", "/app/optimizer"):
        page = screens.get(path)
        assert page.status_code == 200 and "GRC" in page.text
        policy = page.headers["content-security-policy"]
        assert "script-src 'self'" in policy and "unsafe" not in policy
        assert page.headers["cache-control"] == "no-cache"
    assert "immutable" in screens.get("/app/assets/index-abc.js").headers["cache-control"]
    assert screens.get("/app/assets/missing.js").status_code == 404
    assert screens.get("/app/favicon.svg").text == "<svg/>"
    assert screens.get("/").headers["location"] == "/app/"
    assert screens.get("/app").headers["location"] == "/app/"


def test_without_a_build_the_older_pages_still_open(client):
    reply = client.get("/app/")
    assert reply.status_code == 404 and "not built" in reply.text
    assert client.get("/", follow_redirects=False).headers["location"] == "/ui/dashboard"
