"""The link to the compliance part (M08, M09): read its file, keep a copy, link controls to risks."""
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from uuid import uuid4

import pytest

from grc.risk.app.config import RISK_ROOT
from grc.risk.app.ingestion import compliance as source
from grc.risk.app.ingestion.fixtures import load_finding
from shared.services.errors import ApiError

CISO = {"X-API-Key": "test-grc"}
SAMPLE = (RISK_ROOT / "sample_data" / "compliance_export.json").read_bytes()
FINDING = load_finding().model_dump(mode="json")
RISK = {"asset_id": FINDING["asset_id"], "title": "Portal data leak", "description": "Synthetic",
        "stride": FINDING["stride"]}


@pytest.fixture(autouse=True)
def not_configured(monkeypatch):
    monkeypatch.delenv("COMPLIANCE_URL", raising=False)


def changed(**change) -> bytes:
    return json.dumps({**json.loads(SAMPLE), **change}).encode()


def upload(client, data=SAMPLE, headers=CISO):
    return client.post("/api/v1/compliance/file", files={"file": ("x.json", data)}, headers=headers)


def new_risk(client) -> str:
    return client.post("/api/v1/risks", json=RISK, headers=CISO).json()["risk_id"]


@pytest.fixture
def other_part(monkeypatch):
    """A small web server in place of the compliance part."""
    class Handler(BaseHTTPRequestHandler):
        status, body, wait, paths = 200, SAMPLE, 0, []

        def do_GET(self):
            self.paths.append(self.path)
            self.send_response(self.status)
            self.send_header("Location", "/somewhere-else")
            self.end_headers()
            try:
                for start in range(0, len(self.body), 1000):
                    self.wfile.write(self.body[start:start + 1000])
                    time.sleep(self.wait)
            except OSError:
                pass  # the reader gave up, as it should

        def log_message(self, *args):
            pass

    Handler.paths = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("COMPLIANCE_URL", f"http://127.0.0.1:{server.server_port}/")
    yield Handler
    server.shutdown()
    server.server_close()


def test_read_directly_and_keep_a_copy(client, other_part):
    assert client.get("/api/v1/compliance", headers=CISO).status_code == 404
    assert client.post("/api/v1/compliance/refresh", headers=CISO).status_code == 201
    assert other_part.paths == ["/export.json"]
    now = client.get("/api/v1/compliance", headers=CISO).json()
    assert now["source"] == "service" and len(now["controls"]) == 14 and now["gaps"]
    control = next(c for c in now["controls"] if c["control_id"] == "CTL-11")
    assert control["state"] == "drifted" and control["clauses"] and control["risk_ids"] == []
    assert client.get("/api/v1/audit-log", headers=CISO).json()[0]["action"] == "compliance.import"


def test_a_failed_read_keeps_the_last_copy(client, other_part):
    client.post("/api/v1/compliance/refresh", headers=CISO)
    before = client.get("/api/v1/compliance", headers=CISO).json()
    for status, body, code in [(500, b"", 502), (302, b"", 502), (200, b"<html>", 422),
                               (200, SAMPLE[:500], 422)]:
        other_part.status, other_part.body = status, body
        assert client.post("/api/v1/compliance/refresh", headers=CISO).status_code == code
    assert "/somewhere-else" not in other_part.paths
    assert client.get("/api/v1/compliance", headers=CISO).json() == before


def test_the_other_part_is_off_and_risk_still_works(client, monkeypatch):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        monkeypatch.setenv("COMPLIANCE_URL", f"http://127.0.0.1:{probe.getsockname()[1]}")
    reply = client.post("/api/v1/compliance/refresh", headers=CISO)
    assert (reply.status_code, reply.json()["error"]["code"]) == (502, "COMPLIANCE_UNAVAILABLE")
    assert client.get(f"/api/v1/risks/{new_risk(client)}", headers=CISO).status_code == 200


@pytest.mark.parametrize("limit, value", [("SECONDS", 0.3), ("MAX_BYTES", 3000)])
def test_a_slow_or_endless_answer_is_cut(other_part, monkeypatch, limit, value):
    monkeypatch.setattr(source, limit, value)
    other_part.wait = 0.1
    started = time.monotonic()
    with pytest.raises(ApiError) as error:
        source.fetch()
    assert error.value.status_code == 502 and time.monotonic() - started < 2


@pytest.mark.parametrize("url", ["", "file:///c:/windows/win.ini", "localhost:8004", "http://"])
def test_only_a_web_address_from_the_settings_is_read(monkeypatch, url):
    monkeypatch.setenv("COMPLIANCE_URL", url)
    with pytest.raises(ApiError) as error:
        source.fetch()
    assert error.value.status_code in (409, 502)


first = json.loads(SAMPLE)["controls"][0]


@pytest.mark.parametrize("data", [
    b"", b"[]", b"\xff\xfe", b"[" * 100_000,
    changed(schema="compliance-export/0.2"), changed(schema=" "), changed(controls=[]),
    changed(controls=[first, first], traces=[]), changed(controls=[first]),
    changed(generated_at="2026-12-25T10:00:00"),
    changed(controls=[{**first, "state": "fine"}], traces=[]),
    changed(controls=[{**first, "control_id": "../x"}], traces=[]),
    changed(controls=[{**first, "title": "a\x00b"}], traces=[]),
], ids=[str(n) for n in range(13)])
def test_a_wrong_file_is_refused_and_not_stored(client, data):
    reply = upload(client, data)
    assert (reply.status_code, reply.json()["error"]["code"]) == (422, "NOT_A_COMPLIANCE_EXPORT")
    assert client.get("/api/v1/compliance", headers=CISO).status_code == 404


def test_new_fields_from_the_other_part_are_ignored(client):
    assert upload(client, changed(something_new=1)).status_code == 201
    assert upload(client, b" " * (source.MAX_BYTES + 1)).status_code == 413


def test_a_link_changes_no_level_and_can_be_removed(client):
    risk = new_risk(client)
    client.post(f"/api/v1/risks/{risk}/recalculate", headers=CISO, json={
        "method": "nist_sp_800_30", "rationale": "Synthetic", "inputs": {
            "likelihood_of_initiation_or_occurrence": "moderate",
            "likelihood_of_adverse_impact": "low", "impact": "high"}})
    before = client.get(f"/api/v1/risks/{risk}", headers=CISO).json()
    path = f"/api/v1/risks/{risk}/controls"
    assert client.post(path, json={"control_id": "CTL-11"}, headers=CISO).status_code == 422
    upload(client)
    for _ in range(2):  # the second time changes nothing
        [link] = client.post(path, json={"control_id": "CTL-11"}, headers=CISO).json()
    assert link["control"]["state"] == "drifted" and link["control"]["risk_ids"] == [risk]
    assert client.get(f"/api/v1/risks/{risk}", headers=CISO).json() == before
    assert len(client.get(f"/api/v1/risks/{risk}/history", headers=CISO).json()) == 1
    assert client.delete(f"{path}/CTL-11", headers=CISO).json() == []
    assert client.delete(f"{path}/CTL-11", headers=CISO).status_code == 404
    actions = [row["action"] for row in client.get("/api/v1/audit-log", headers=CISO).json()]
    assert actions.count("risk.link_control:CTL-11") == actions.count("risk.unlink_control:CTL-11") == 1


def test_the_newest_copy_counts_and_a_missing_control_is_said(client):
    risk = new_risk(client)
    upload(client)
    client.post(f"/api/v1/risks/{risk}/controls", json={"control_id": "CTL-11"}, headers=CISO)
    upload(client, changed(controls=[{**first, "state": "implemented"}], traces=[]))
    now = client.get("/api/v1/compliance", headers=CISO).json()
    assert [(c["control_id"], c["state"]) for c in now["controls"]] == [("CTL-01", "implemented")]
    [link] = client.get(f"/api/v1/risks/{risk}/controls", headers=CISO).json()
    assert link["control_id"] == "CTL-11" and link["control"] is None


def test_unknown_risk_or_control(client):
    upload(client)
    path = f"/api/v1/risks/{uuid4()}/controls"
    assert client.get(path, headers=CISO).status_code == 404
    assert client.post(path, json={"control_id": "CTL-01"}, headers=CISO).status_code == 404
    path = f"/api/v1/risks/{new_risk(client)}/controls"
    assert client.post(path, json={"control_id": "CTL-99"}, headers=CISO).status_code == 422


@pytest.mark.parametrize("key, status", [(None, 401), ("test-red", 403), ("test-webhook", 401)])
def test_only_ciso_and_admin(client, key, status):
    headers = {"X-API-Key": key} if key else {}
    assert upload(client, headers=headers).status_code == status
    assert client.get("/api/v1/compliance", headers=headers).status_code == status
    assert client.post("/api/v1/compliance/refresh", headers=headers).status_code == status


def test_story_on_the_screen(client, other_part):
    client.post("/ui/login", data={"key": "test-grc"})
    assert "Nothing received yet" in client.get("/ui/compliance").text
    page = client.post("/ui/compliance/refresh")
    assert page.url.path == "/ui/compliance" and "Not linked: needs review" in page.text
    risk = client.post("/ui/risks/new", data=RISK).url.path
    assert "Failing because of a finding" not in client.get(risk).text
    client.post("/webhooks/finding", json=FINDING, headers={"X-API-Key": "test-webhook"})
    page = client.get(risk).text  # the same finding_id is the evidence in the other part
    assert "Failing because of a finding" in page and "Link CTL-11" in page
    page = client.post(f"{risk}/link-control", data={"control_id": "CTL-11"}).text
    assert 'class="level drifted"' in page and "Link CTL-11" not in page
    assert RISK["title"] in client.get("/ui/compliance").text
    assert "No control is linked" in client.post(f"{risk}/unlink-control",
                                                 data={"control_id": "CTL-11"}).text
    assert client.post(f"{risk}/link-control", data={"control_id": "nope"}).status_code == 422


def test_mistakes_are_shown_on_the_screen(client):
    client.post("/ui/login", data={"key": "test-grc"})
    page = client.post("/ui/compliance/refresh")
    assert page.status_code == 409 and "COMPLIANCE_URL is not set" in page.text
    page = client.post("/ui/compliance/file", files={"file": ("x.json", b"nonsense")})
    assert page.status_code == 422 and 'role="alert"' in page.text
    attack = "<script>alert(1)</script>"
    page = client.post("/ui/compliance/file", files={
        "file": ("x.json", changed(controls=[{**first, "title": attack}], traces=[]))})
    assert attack not in page.text and "&lt;script&gt;" in page.text


def test_the_real_compliance_code_still_fits(tmp_path, monkeypatch):
    """The agreement between the two parts. Skipped if only this part is here."""
    analysis = pytest.importorskip("grc.compliance.analysis")
    from grc.compliance import store
    monkeypatch.setenv("COMPLIANCE_DB", str(tmp_path / "compliance.db"))
    store.init()
    export = source.parse(json.dumps(analysis.export()).encode())
    assert {c.control_id for c in export.controls} == {t.control.control_id for t in export.traces}
