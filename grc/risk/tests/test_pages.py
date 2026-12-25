"""The screens: sign-in, and the M10-03 story as a person sees it."""
import re

import pytest

from grc.risk.app.config import RISK_ROOT
from grc.risk.app.ingestion.fixtures import load_finding, load_incident

FINDING = load_finding().model_dump(mode="json")
INCIDENT = load_incident().model_dump(mode="json")
HOOK = {"X-API-Key": "test-webhook"}
RISK = {"asset_id": FINDING["asset_id"], "title": "Portal data leak", "description": "Synthetic",
        "stride": FINDING["stride"]}
LEVELS = {"initiation": "moderate", "adverse": "low", "impact": "high", "rationale": "Synthetic"}


@pytest.fixture
def browser(client):
    assert client.post("/ui/login", data={"key": "test-grc"}).url.path == "/ui/dashboard"
    return client


def change(page) -> list[str]:
    """Inherent (before, now), then residual (before containment, after)."""
    return re.findall(r'class="level (\w*)"', page.text.split("<h2>Assess</h2>")[0])


def test_story_on_the_screen(browser):
    page = browser.post("/ui/risks/new", data=RISK)
    risk = page.url.path
    assert "Not assessed" in page.text
    assert change(browser.post(f"{risk}/assess", data=LEVELS)) == ["low", "low"]
    browser.post("/webhooks/finding", json=FINDING, headers=HOOK)
    page = browser.get(risk)
    assert change(page) == ["low", "high", "high"]
    assert FINDING["title"] in page.text and "rule verified-finding-1" in page.text
    assert 'class="level high"' in browser.get("/ui/risks").text
    browser.post("/webhooks/incident", json=INCIDENT, headers=HOOK)
    page = browser.get(risk)
    assert change(page) == ["low", "high", "high", "moderate"]
    assert "rule executed-containment-1" in page.text
    assets = browser.get("/ui/assets").text
    assert "payments-api-01" in assets and RISK["title"] in assets
    for path in ("/ui/incidents", "/ui/findings", "/ui/methods", "/ui/threats", "/ui/audit"):
        assert browser.get(path).status_code == 200


def test_link_by_hand_on_the_screen(browser):
    risk = browser.post("/ui/risks/new", data={**RISK, "stride": ""}).url.path
    browser.post(f"{risk}/assess", data=LEVELS)
    browser.post("/webhooks/finding", json=FINDING, headers=HOOK)
    assert "1 finding</a> not linked" in browser.get("/ui/risks").text
    page = browser.post(f"{risk}/link", data={"finding_id": FINDING["finding_id"]})
    assert change(page) == ["low", "high", "high"]


def test_link_incident_by_hand_on_the_screen(browser):
    risk = browser.post("/ui/risks/new", data=RISK).url.path
    browser.post(f"{risk}/assess", data={**LEVELS, "adverse": "very_high"})
    browser.post("/webhooks/incident", json=INCIDENT, headers=HOOK)
    assert "1 incident</a> not linked" in browser.get("/ui/risks").text
    page = browser.post(f"{risk}/link-incident", data={"incident_id": INCIDENT["incident_id"]})
    assert change(page)[-2:] == ["high", "moderate"]


@pytest.mark.parametrize("path", ["/", "/ui/dashboard", "/ui/compliance/risk_export.json", "/ui/risks", "/ui/risks/new", "/ui/findings", "/ui/incidents", "/ui/assets", "/ui/bia", "/ui/threats",
                                  "/ui/optimizer", "/ui/safeguards/new/cramm",
                                  "/ui/approvals", "/ui/exceptions/new",
                                  "/ui/methods", "/ui/audit",
                                  "/ui/continuity", "/ui/vendors", "/ui/breaches",
                                  "/ui/breaches/new", "/ui/csirt", "/ui/reviews", "/ui/compliance",
                                  "/ui/reports/continuity.pdf"])
def test_pages_need_sign_in(client, path):
    assert client.get(path).url.path == "/ui/login"


def test_forms_need_sign_in(client):
    assert client.post("/ui/risks/new", data=RISK).url.path == "/ui/login"
    assert client.get("/api/v1/risks", headers={"X-API-Key": "test-grc"}).json() == []


@pytest.mark.parametrize("key", ["", "wrong", "test-red", "test-blue", "test-webhook"])
def test_other_keys_cannot_sign_in(client, key):
    assert client.post("/ui/login", data={"key": key}).status_code == 401
    assert client.get("/ui/risks").url.path == "/ui/login"


def test_sign_out_ends_the_session(browser):
    cookie = browser.cookies["grc_session"]
    browser.post("/ui/logout")
    browser.cookies.set("grc_session", cookie)  # an old copy of the cookie is useless
    assert browser.get("/ui/risks").url.path == "/ui/login"


def test_mistakes_are_shown_and_nothing_is_saved(browser):
    page = browser.post("/ui/risks/new", data={**RISK, "title": " "})
    assert page.status_code == 422 and 'role="alert"' in page.text
    risk = browser.post("/ui/risks/new", data=RISK).url.path
    page = browser.post(f"{risk}/assess", data={**LEVELS, "impact": "huge"})
    assert page.status_code == 422 and "Not assessed yet" in page.text


def test_text_is_never_run_as_html(browser):
    attack = "<script>alert(1)</script>"
    page = browser.post("/ui/risks/new", data={**RISK, "title": attack, "description": attack})
    assert attack not in page.text and "&lt;script&gt;" in page.text
    assert "default-src 'none'" in page.headers["Content-Security-Policy"]


def test_screens_load_nothing_from_the_internet():
    for file in (RISK_ROOT / "app" / "web").rglob("*.*"):
        if file.suffix in (".html", ".css"):
            assert not re.search(r"https?://|//[a-z]", file.read_text(encoding="utf-8")), file
