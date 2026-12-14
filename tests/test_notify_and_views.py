from datetime import datetime, timedelta, timezone
from uuid import uuid4

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from shared.database import db
from shared.services.notify import deliver_due

RED = {"X-API-Key": "test-red"}


def test_notification_survives_grc_outage(client):
    import json
    from pathlib import Path
    body = json.loads((Path(__file__).parents[1] / "fixtures" / "finding_sample.json").read_text())
    body["finding_id"] = str(uuid4())
    assert client.post("/api/v1/findings", json=body, headers=RED).status_code == 201

    def grc_down(url, **kwargs):
        raise httpx.ConnectError("GRC is down")

    received = []

    def grc_up(url, **kwargs):
        received.append(kwargs["json"].get("finding_id"))
        return httpx.Response(200, request=httpx.Request("POST", url))

    now = datetime.now(timezone.utc)
    assert deliver_due("http://grc", grc_down, now) == 0
    assert deliver_due("http://grc", grc_up, now) == 0          # still backing off
    assert deliver_due("http://grc", grc_up, now + timedelta(minutes=10)) >= 1
    assert body["finding_id"] in received
    with Session(db.engine) as session:
        assert not session.scalars(select(db.Outbox).where(db.Outbox.delivered_at.is_(None))).all()


def test_workspace_and_role(client):
    assert "Workspace" in client.get("/workspace").text
    assert client.get("/api/v1/me", headers=RED).json() == {"role": "red_operator"}
    assert client.get("/api/v1/me").status_code == 401
