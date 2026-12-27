"""The Blue web application through its real HTTP interface. Synthetic data only; response is always simulated."""
import json
import subprocess
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from blue.anomaly import pipeline
from blue.web import service as service_module
from blue.web.app import create_app

KEYS = {"BLUE_API_KEY": "blue-test-key", "RED_API_KEY": "red-test-key", "GRC_API_KEY": "grc-test-key",
        "ADMIN_API_KEY": "admin-test-key"}
UI = {"X-Blue-UI": "1"}
RUN = "3f1c2a9e-1111-4222-8333-abcdefabcdef"


def spray(source="203.0.113.50", host="web-portal-01", day="2026-12-01"):
    return "\n".join(f"{day}T10:00:{n:02d}Z {host} sshd[7]: Failed password for {user} from {source} port 40000 ssh2 "
                     f"X-Exercise-Run-ID: {RUN}" for n, user in enumerate(("s.a", "s.b", "s.c", "s.d"))).encode()


@pytest.fixture
def client(tmp_path, monkeypatch):
    for name, value in KEYS.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("BLUE_SHARED_API_URL", raising=False)
    with TestClient(create_app(tmp_path / "data"), headers=UI) as client:
        assert client.post("/api/session", json={"name": "Mona", "key": KEYS["BLUE_API_KEY"]}).status_code == 200
        yield client


@pytest.fixture(scope="module")
def small_model():
    return pipeline.run(per_kind=8, test_per_kind=2)


def upload(client, data, source="auth", provenance="synthetic", **more):
    return client.post(f"/api/collectors/{source}", params={"name": "test.log", "provenance": provenance, **more},
                       content=data)


def opened(client, **kwargs):
    assert upload(client, spray(**kwargs)).status_code == 201
    alert = client.get("/api/alerts").json()["items"][0]
    return client.post(f"/api/alerts/{alert['id']}/incident").json()["id"]


# --- sign-in ---

def test_nothing_without_a_key(tmp_path, monkeypatch):
    for name, value in KEYS.items():
        monkeypatch.setenv(name, value)
    client = TestClient(create_app(tmp_path), headers=UI)
    paths = [route.path for route in client.app.routes if route.path.startswith("/api") and "GET" in route.methods]
    assert len(paths) > 15
    for path in paths:
        assert client.get(path.replace("{number}", "1").replace("{key}", "x")).status_code == 401, path
    assert client.post("/api/collectors/samples").status_code == 401
    for key in ("wrong", KEYS["RED_API_KEY"], KEYS["GRC_API_KEY"]):
        assert client.post("/api/session", json={"name": "Mona", "key": key}).status_code == 401
    assert client.get("/api/overview", headers={"X-API-Key": KEYS["RED_API_KEY"]}).status_code == 403
    assert client.get("/api/overview", headers={"X-API-Key": KEYS["BLUE_API_KEY"]}).status_code == 200


def test_wrong_keys_are_slowed_down_and_sign_out_works(client):
    for _ in range(5):
        client.post("/api/session", json={"name": "Mona", "key": "wrong"})
    assert client.post("/api/session", json={"name": "Mona", "key": KEYS["BLUE_API_KEY"]}).status_code == 429
    assert client.delete("/api/session").status_code == 204
    assert client.get("/api/overview").status_code == 401


def test_another_site_cannot_use_the_cookie(client):
    assert client.post("/api/collectors/samples", headers={"X-Blue-UI": ""}).status_code == 403
    assert client.get("/api/overview", headers={"Host": "evil.example"}).status_code == 400
    page = client.get("/")
    assert "default-src 'self'" in page.headers["content-security-policy"] and page.headers["x-frame-options"] == "DENY"


def test_no_key_reaches_the_browser(client):
    client.post("/api/collectors/samples")
    static = Path(service_module.__file__).with_name("static")
    text = "".join(f.read_text("utf-8") for f in static.iterdir())
    text += "".join(client.get(f"/api/{p}").text for p in ("settings", "health", "audit", "overview", "session"))
    assert not any(key in text for key in KEYS.values())


# --- collection ---

def test_samples_of_every_collector(client):
    result = client.post("/api/collectors/samples").json()
    assert {r["source"] for r in result} == {"auth", "syslog", "auditd", "suricata", "firewall", "windows"}
    overview = client.get("/api/overview").json()
    assert overview["active_collectors"] == 6 and overview["provenance"] == {"synthetic": overview["events"]}
    assert overview["anomalies"] is None                      # no model yet, so no invented number
    types = {a["alert_type"] for a in client.get("/api/alerts").json()["items"]}
    assert {"kerberoasting", "password_spraying", "arp_spoofing"} <= types
    assert client.post("/api/collectors/samples").status_code == 409


def test_search_filters_and_pages(client):
    client.post("/api/collectors/samples")
    total = client.get("/api/events").json()["total"]
    first, second = (client.get("/api/events", params={"size": 10, "page_number": n}).json() for n in (1, 2))
    assert first["total"] == total and len(first["items"]) == 10
    assert not {e["id"] for e in first["items"]} & {e["id"] for e in second["items"]}
    windows = client.get("/api/events", params={"source": "windows", "size": 200}).json()["items"]
    assert windows and {e["source"] for e in windows} == {"windows"}
    assert client.get("/api/events", params={"search": "app-linux-01"}).json()["total"] > 0
    for odd in ("%", "_____________________________________________________________", "' OR 1=1 --"):
        assert client.get("/api/events", params={"search": odd}).json()["total"] < total
    event = client.get(f"/api/events/{windows[0]['id']}").json()
    assert event["raw_log"] and event["file"] == "synthetic_events.xml"
    assert client.get("/api/events/999999").status_code == 404


def test_bad_files_get_a_clear_answer(client):
    bad = upload(client, b"nonsense\n").json()
    assert (bad["events"], bad["bad"]) == (0, 1)
    assert "failing" in {c["state"] for c in client.get("/api/collectors").json()["collectors"]}
    assert upload(client, b"").status_code == 422
    assert upload(client, spray(), offset="2 hours").status_code == 422
    assert upload(client, spray(), asset="no-such-host").status_code == 422
    assert upload(client, b"# SYNTHETIC\n" + spray(), provenance="lab").status_code == 422
    assert upload(client, b"x" * (20 * 1024 * 1024 + 1)).status_code == 413
    assert upload(client, spray()).status_code == 201 and upload(client, spray()).status_code == 409


def test_windows_line_endings_and_script_text_stay_plain_data(client):
    line = (b"2026-12-01T10:00:00Z web-portal-01 sshd[7]: "
            b"Failed password for <script>alert(1)</script> from 10.0.0.9 port 1 ssh2")
    assert upload(client, line + b"\r\n" + spray().replace(b"\n", b"\r\n")).json()["events"] == 5
    assert "innerHTML" not in "".join(f.read_text("utf-8") for f in
                                      Path(service_module.__file__).with_name("static").glob("*.js"))


def test_exercise_tags_are_kept_out_of_events_but_the_run_id_reaches_the_incident(client):
    key = opened(client)
    everything = client.get("/api/events").text + client.get("/api/alerts").text + client.get("/api/evidence").text
    assert RUN not in everything and "Exercise" not in everything
    assert client.get(f"/api/incidents/{key}").json()["data"]["exercise_run_id"] == RUN


def test_lab_and_synthetic_events_never_make_one_alert_together(client):
    lines = spray().splitlines()
    upload(client, b"\n".join(lines[:2]))
    upload(client, b"\n".join(lines[2:]), provenance="lab")
    assert client.get("/api/alerts").json()["total"] == 0


# --- rules and alerts ---

def test_rule_settings_work_and_bad_ones_are_refused(client):
    upload(client, spray())
    assert client.get("/api/alerts").json()["total"] == 1
    assert client.patch("/api/settings", json={"rules": {"spray_min_users": 9}}).status_code == 200
    assert client.get("/api/alerts").json()["total"] == 0
    for bad in ({"rules": {"spray_min_users": 0}}, {"rules": {"nonsense": 1}}, {"ml_threshold": 2},
                {"rules": {"arp_ignore_ips": 1}}):
        assert client.patch("/api/settings", json=bad).status_code == 422, bad
    assert client.get("/api/settings").json()["rules"]["spray_min_users"] == 9
    rule = {r["name"]: r for r in client.get("/api/rules").json()}
    assert rule["kerberoasting"]["not_checked"] == ["synthetic"] and rule["password_spraying"]["threshold"] == 9


def test_what_people_decide_about_an_alert_is_kept(client):
    upload(client, spray())
    key = client.get("/api/alerts").json()["items"][0]["id"]
    assert client.patch(f"/api/alerts/{key}", json={"status": "dismissed"}).status_code == 422
    assert client.patch(f"/api/alerts/{key}", json={"status": "dismissed", "note": "our test"}).status_code == 200
    upload(client, spray(source="203.0.113.60", day="2026-12-02"))
    alert = client.get(f"/api/alerts/{key}").json()
    assert (alert["status"], alert["note"], len(alert["event_ids"])) == ("dismissed", "our test", 4)
    assert client.post(f"/api/alerts/{key}/incident").status_code == 409


# --- model ---

def test_train_save_and_use_the_model(client, small_model, monkeypatch, tmp_path):
    monkeypatch.setattr(service_module.pipeline, "run", lambda: small_model)
    client.post("/api/collectors/samples")
    assert client.get("/api/anomalies").json()["trained"] is False
    assert client.post("/api/model").json()["info"]["test"]["at_threshold"]["f1"] > 0
    windows = client.get("/api/anomalies").json()
    assert windows["trained"] and windows["items"][0]["over"]
    detail = client.get(f"/api/anomalies/{windows['items'][0]['id']}").json()
    assert detail["base"] + sum(f["move"] for f in detail["features"]) == pytest.approx(detail["score"])
    assert detail["event_ids"]
    client.patch("/api/settings", json={"ml_threshold": 0.95})
    assert client.get("/api/anomalies", params={"only": True}).json()["total"] <= windows["total"]
    # a restart loads the same model; a changed file is refused, and the rest still works
    assert create_app(tmp_path / "data").state.service.trained is not None
    (tmp_path / "data" / "model" / "model.joblib").write_bytes(b"changed")
    restarted = create_app(tmp_path / "data").state.service
    assert restarted.trained is None and "changed after training" in restarted.model_problem


# --- incidents and response ---

def test_from_alert_to_resolved_incident(client, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("a command was started")
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    key = opened(client)
    incident = client.get(f"/api/incidents/{key}").json()
    assert incident["status"] == "open" and len(incident["evidence"]) == 4
    assert all(e["intact"] for e in incident["evidence"])
    request = incident["requests"][0]
    assert (request["kind"], request["status"], request["tier"]) == ("block_ip", "pending_approval", 1)
    assert client.patch(f"/api/incidents/{key}", json={"status": "investigating"}).json()["status"] == "investigating"
    assert client.patch(f"/api/incidents/{key}", json={"status": "resolved", "note": "x"}).status_code == 409
    done = client.post(f"/api/requests/{request['request_id']}/decision", json={"approve": True}).json()
    assert (done["status"], done["dry_run"], done["approver"]) == ("dry_run", True, "Mona")
    assert client.post(f"/api/requests/{request['request_id']}/decision", json={"approve": True}).status_code == 409
    for other in client.get(f"/api/incidents/{key}").json()["requests"]:
        if other["status"] == "pending_approval":
            client.post(f"/api/requests/{other['request_id']}/decision",
                        json={"approve": False, "reason": "not needed"})
    assert client.patch(f"/api/incidents/{key}", json={"status": "resolved"}).status_code == 422
    closed = client.patch(f"/api/incidents/{key}", json={"status": "resolved", "note": "account locked"}).json()
    data = closed["data"]
    assert closed["status"] == "resolved" and data["resolved_at"] and data["mttr_sec"] > 0
    # a simulation contained nothing, and GRC must not be told otherwise
    assert data["containment"]["action"].endswith("(dry run)") and data["contained_at"] is None
    assert data["containment"]["status"] == "pending_approval"
    assert client.patch(f"/api/incidents/{key}", json={"status": "open"}).status_code == 409
    assert [h["action"] for h in closed["history"]][0] == "incident.open"
    assert {h["name"] for h in closed["history"]} == {"Mona"}


def test_false_positive_rejects_what_waits(client):
    key = opened(client)
    closed = client.patch(f"/api/incidents/{key}", json={"status": "false_positive", "note": "our scanner"}).json()
    assert {r["status"] for r in closed["requests"]} == {"rejected"}
    assert closed["data"]["containment"]["status"] == "rejected"


def test_changed_evidence_is_visible(client):
    opened(client)
    store = client.app.state.service.store
    with store.lock, store.db:
        store.db.execute("UPDATE evidence SET raw_log = 'other' WHERE id = 1")
    assert client.get("/api/evidence").json()["changed"] == 1
    assert {h["name"]: h["state"] for h in client.get("/api/health").json()}["Evidence"] == "problem"


def test_send_to_the_shared_api(client, monkeypatch):
    key = opened(client)
    assert client.post(f"/api/incidents/{key}/send").status_code == 409          # not configured
    service = client.app.state.service
    service.shared_url, service.shared_key = "http://127.0.0.1:9", "k"

    def down(*args, **kwargs):
        raise httpx.ConnectError("refused")
    monkeypatch.setattr("blue.response.incidents.httpx.post", down)
    assert client.post(f"/api/incidents/{key}/send").status_code == 502          # not running
    assert client.get(f"/api/incidents/{key}").json()["sync"] == "not sent"
    seen = {}

    def post(url, **kwargs):
        seen.update(kwargs["json"] if "json" in kwargs else json.loads(kwargs["content"]))
        return httpx.Response(201, request=httpx.Request("POST", url), json={})
    monkeypatch.setattr("blue.response.incidents.httpx.post", post)
    assert client.post(f"/api/incidents/{key}/send").status_code == 200
    assert seen["incident_id"] == key and client.get(f"/api/incidents/{key}").json()["sync"] == "sent"
    client.patch(f"/api/incidents/{key}", json={"status": "false_positive", "note": "test"})
    assert client.get(f"/api/incidents/{key}").json()["sync"] == "changed since sent"


# --- found by the final audit ---

def test_same_log_as_lab_and_as_synthetic_gives_two_incidents(client):
    assert upload(client, spray(), provenance="lab").status_code == 201
    assert upload(client, spray() + b"\n", provenance="synthetic").status_code == 201
    alerts = client.get("/api/alerts").json()["items"]
    made = [client.post(f"/api/alerts/{a['id']}/incident") for a in alerts]
    assert [m.status_code for m in made] == [201, 201] and made[0].json() != made[1].json()
    assert client.get("/api/alerts", params={"provenance": "lab"}).json()["total"] == 1


def test_wrong_script_keys_are_slowed_down_too_but_do_not_lock_the_browser(client):
    script = TestClient(client.app)
    codes = [script.get("/api/overview", headers={"X-API-Key": "wrong"}).status_code for _ in range(7)]
    assert codes == [401] * 5 + [429] * 2
    assert client.post("/api/session", json={"name": "Mona", "key": KEYS["BLUE_API_KEY"]}).status_code == 200


def test_numbers_that_are_too_large_get_an_answer(client):
    for path in ("events", "anomalies"):
        assert client.get(f"/api/{path}/{10 ** 25}").status_code == 422
    for value in (10 ** 15, 10 ** 30, True, 0):
        assert client.patch("/api/settings", json={"rules": {"spray_window_sec": value}}).status_code == 422
    assert client.get("/api/settings").json()["rules"]["spray_window_sec"] == 300


def test_impossible_years_are_bad_lines_and_the_rest_is_collected(client, small_model):
    client.app.state.service.trained = small_model
    for source in ("10.10.3.5", "203.0.113.50"):           # a company address and an outside one
        lines = b"\n".join(spray(source, day=day) for day in ("0001-01-01", "9999-12-31", "2026-12-01"))
        reply = upload(client, lines)
        assert reply.status_code == 201 and (reply.json()["events"], reply.json()["bad"]) == (4, 8)
    xml = (Path(service_module.ROOT) / "windows_collector/samples/synthetic_events.xml").read_text(encoding="utf-8")
    first, rest = xml.split("SystemTime=\"2026", 1)
    reply = upload(client, f'{first}SystemTime="1601{rest}'.encode(), "windows").json()
    assert reply["bad"] == 1 and reply["events"] > 10


def test_a_cut_off_line_in_the_action_log_does_not_stop_the_application(client, tmp_path):
    incident = opened(client)
    log = tmp_path / "data" / "actions.jsonl"
    before = log.read_text().count("\n")
    with log.open("a") as file:
        file.write('{"request_id": "cut o')
    with TestClient(create_app(tmp_path / "data"), headers=UI) as again:
        again.post("/api/session", json={"name": "Mona", "key": KEYS["BLUE_API_KEY"]})
        waiting = [r for r in again.get("/api/requests").json() if r["status"] == "pending_approval"]
        assert waiting and waiting[0]["incident_id"] == incident
        assert "unreadable" in str(again.get("/api/health").json())
        done = again.post(f"/api/requests/{waiting[0]['request_id']}/decision", json={"approve": True})
        assert done.json()["status"] == "dry_run"
    lines = log.read_text().splitlines()                   # the damaged line stays as it is, the new one is whole
    assert lines[before] == '{"request_id": "cut o' and json.loads(lines[-1])["status"] == "dry_run"
