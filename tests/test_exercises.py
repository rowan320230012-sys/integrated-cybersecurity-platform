from shared.tagging import extract_tags, strip_tags, tag_headers

RED = {"X-API-Key": "test-red"}
BLUE = {"X-API-Key": "test-blue"}
ADMIN = {"X-API-Key": "test-admin"}
ASSET = "a1000000-0000-4000-8000-000000000002"


def new_run(client, **changes):
    body = {"name": "run-1", "target_asset_ids": [ASSET], **changes}
    return client.post("/api/v1/exercises", json=body, headers=RED)


def test_no_key_is_401_and_wrong_role_is_403(client):
    reply = client.get("/api/v1/assets/profile")
    assert reply.status_code == 401
    assert reply.json()["error"]["code"] == "UNAUTHORIZED" and reply.json()["request_id"]
    body = {"name": "x", "target_asset_ids": [ASSET]}
    assert client.post("/api/v1/exercises", json=body, headers=BLUE).status_code == 403


def test_create_read_close_and_audit(client):
    run = new_run(client)
    assert run.status_code == 201 and run.json()["started_at"].endswith("Z")
    url = f"/api/v1/exercises/{run.json()['run_id']}"
    assert client.get(url, headers=BLUE).json()["status"] == "active"
    closed = client.patch(url, json={"status": "completed"}, headers=RED).json()
    assert closed["status"] == "completed" and closed["ended_at"]
    actions = [r["action"] for r in client.get("/api/v1/admin/audit", headers=ADMIN).json()]
    assert {"exercise.create", "exercise.close"} <= set(actions)


def test_bad_input_is_422(client):
    assert new_run(client, target_asset_ids=["00000000-0000-4000-8000-000000000000"]).status_code == 422
    assert new_run(client, name="").status_code == 422
    broken = client.post("/api/v1/exercises", content="{oops",
                         headers={**RED, "Content-Type": "application/json"})
    assert broken.status_code == 422


def test_tags_are_found_and_then_removed():
    run_id = "b7e2a9c0-2f4d-4e0a-9a11-5c6d7e8f9a0b"
    event = {"src_ip": "10.10.0.99", "headers": tag_headers(run_id, "recon"),
             "raw_log": f"GET / X-Exercise-Run-ID={run_id} X-Attack-Stage: recon"}
    assert extract_tags(event)["X-Exercise-Run-ID"] == run_id
    clean = strip_tags(event)
    text = str(clean).lower()
    assert run_id not in text and "x-exercise" not in text and "x-attack" not in text
    assert clean["src_ip"] == "10.10.0.99"
    assert run_id in str(event)  # the original is untouched
