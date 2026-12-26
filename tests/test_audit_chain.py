"""Tamper-evident audit log (E04-01): changes and removals are found."""
from concurrent.futures import ThreadPoolExecutor

from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session

from shared.database import db
from shared.services import auditlog

RED = {"X-API-Key": "test-red"}
BLUE = {"X-API-Key": "test-blue"}
GRC = {"X-API-Key": "test-grc"}
ADMIN = {"X-API-Key": "test-admin"}
ASSET = "a1000000-0000-4000-8000-000000000002"
VERIFY = "/api/v1/admin/audit/verify"


def run(client, name="chain"):
    reply = client.post("/api/v1/exercises", json={"name": name, "target_asset_ids": [ASSET]},
                        headers=RED)
    assert reply.status_code == 201
    return reply.json()["run_id"]


def test_chain_is_valid_after_activity_and_roles_are_checked(client):
    run(client), run(client)
    report = client.get(VERIFY, headers=ADMIN).json()
    assert report["valid"] is True and report["checked"] >= 2 and report["first_problem"] is None
    assert report["head_seal"] and len(report["head_seal"]) == 64
    assert client.get(VERIFY, headers=GRC).status_code == 200
    assert client.get(VERIFY, headers=RED).status_code == 403
    assert client.get(VERIFY, headers=BLUE).status_code == 403
    assert client.get(VERIFY).status_code == 401
    rows = client.get("/api/v1/admin/audit", headers=ADMIN).json()
    assert rows[0]["row_hash"] and rows[0]["prev_hash"] == rows[1]["row_hash"]


def test_a_changed_row_is_found(client):
    run(client), run(client)
    with Session(db.engine) as session:
        row = session.scalars(select(db.AuditLog).order_by(db.AuditLog.id.desc())).first()
        row_id, original = row.id, row.role
        row.role = "ciso"  # someone rewrites who did it
        session.commit()
    try:
        report = client.get(VERIFY, headers=ADMIN).json()
        assert report["valid"] is False and report["first_problem"]["id"] == row_id
    finally:
        with Session(db.engine) as session:
            session.get(db.AuditLog, row_id).role = original
            session.commit()
    assert client.get(VERIFY, headers=ADMIN).json()["valid"] is True


def test_a_removed_row_is_found(client):
    run(client), run(client), run(client)
    with Session(db.engine) as session:
        middle = session.scalars(select(db.AuditLog).order_by(db.AuditLog.id.desc())).all()[1]
        saved = {c.name: getattr(middle, c.name) for c in db.AuditLog.__table__.columns}
        session.delete(middle)
        session.commit()
    try:
        report = client.get(VERIFY, headers=ADMIN).json()
        assert report["valid"] is False and report["first_problem"]["id"] > saved["id"]
    finally:
        with Session(db.engine) as session:
            session.add(db.AuditLog(**saved))
            session.commit()
    assert client.get(VERIFY, headers=ADMIN).json()["valid"] is True


def test_writes_from_many_threads_keep_one_chain(client):
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda n: run(client, f"parallel-{n}"), range(24)))
    report = client.get(VERIFY, headers=ADMIN).json()
    assert report["valid"] is True, report


def fresh(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path}/chain.db")
    db.Base.metadata.create_all(engine)
    return engine


def test_with_a_key_the_chain_cannot_be_rebuilt_without_it(tmp_path, monkeypatch):
    monkeypatch.setenv("AUDIT_HMAC_KEY", "first-secret")
    with Session(fresh(tmp_path)) as session:
        for n in range(3):
            auditlog.append(session, "admin", f"test.{n}", "x", f"req-{n}")
        session.commit()
        report = auditlog.verify(session)
        assert report["valid"] and report["keyed"] and report["checked"] == 3
        monkeypatch.setenv("AUDIT_HMAC_KEY", "someone-else")  # a forger without the key
        assert auditlog.verify(session)["valid"] is False


def test_old_database_is_upgraded_and_old_rows_count_as_before_the_chain(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path}/old.db")
    with engine.begin() as connection:  # the table as the first version made it
        connection.execute(text(
            "CREATE TABLE audit_log (id INTEGER PRIMARY KEY, at VARCHAR, role VARCHAR, "
            "action VARCHAR, entity_id VARCHAR, request_id VARCHAR)"))
        for n in range(2):
            connection.execute(text(
                "INSERT INTO audit_log (at, role, action, entity_id, request_id) "
                f"VALUES ('2026-12-01T00:00:0{n}Z', 'admin', 'old.{n}', 'x', 'r{n}')"))
    db.add_missing_columns(engine)
    db.add_missing_columns(engine)  # running it twice is harmless
    with Session(engine) as session:
        auditlog.append(session, "admin", "new.1", "x", "r3")
        auditlog.append(session, "admin", "new.2", "x", "r4")
        session.commit()
        report = auditlog.verify(session)
    assert report["valid"] and report["before_chain"] == 2 and report["checked"] == 2


def test_key_added_later_keeps_the_log_valid_but_reports_the_early_rows(tmp_path, monkeypatch):
    monkeypatch.delenv("AUDIT_HMAC_KEY", raising=False)
    with Session(fresh(tmp_path)) as session:
        for n in range(2):
            auditlog.append(session, "admin", f"before.{n}", "x", f"a{n}")
        monkeypatch.setenv("AUDIT_HMAC_KEY", "added-later")
        for n in range(2):
            auditlog.append(session, "admin", f"after.{n}", "x", f"b{n}")
        session.commit()
        report = auditlog.verify(session)
        assert report["valid"] and report["checked"] == 4 and report["sealed_without_key"] == 2
        # going back to an unkeyed seal after keyed rows exist is not allowed
        monkeypatch.delenv("AUDIT_HMAC_KEY")
        auditlog.append(session, "admin", "downgrade", "x", "c0")
        monkeypatch.setenv("AUDIT_HMAC_KEY", "added-later")
        assert auditlog.verify(session)["valid"] is False
