"""The compliance subsystem's own database (SQLite). Nothing here touches M01's database."""
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).parent
SCHEMA = """
CREATE TABLE IF NOT EXISTS documents(doc_id TEXT PRIMARY KEY, name TEXT, framework TEXT, added_at TEXT);
CREATE TABLE IF NOT EXISTS clauses(id TEXT PRIMARY KEY, doc_id TEXT, data TEXT);
CREATE VIRTUAL TABLE IF NOT EXISTS clause_fts USING fts5(id UNINDEXED, body);
CREATE TABLE IF NOT EXISTS reviews(item TEXT PRIMARY KEY, status TEXT, reviewer TEXT, note TEXT, at TEXT);
CREATE TABLE IF NOT EXISTS ai_mappings(id TEXT PRIMARY KEY, data TEXT);
CREATE TABLE IF NOT EXISTS ai_models(model_id TEXT PRIMARY KEY, data TEXT);
"""


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def db_path() -> Path:
    return Path(os.getenv("COMPLIANCE_DB") or HERE / "var" / "compliance.db")


@contextmanager
def connect():
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    try:
        with con:  # commit, or roll back on error
            yield con
    finally:
        con.close()


def init() -> None:
    with connect() as con:
        con.executescript(SCHEMA)
    core = json.loads((HERE / "data" / "core_clauses.json").read_text(encoding="utf-8"))
    with connect() as con:
        con.execute("DELETE FROM clause_fts WHERE id IN (SELECT id FROM clauses WHERE doc_id='core')")
        con.execute("DELETE FROM clauses WHERE doc_id='core'")
        for clause in core:
            put_clause(con, "core", clause)
        con.execute("INSERT OR REPLACE INTO documents VALUES('core','Core knowledge base','many',?)", (now(),))
        for model in json.loads((HERE / "data" / "ai_models.json").read_text(encoding="utf-8")):
            con.execute("INSERT OR IGNORE INTO ai_models VALUES(?,?)",
                        (model["model_id"], json.dumps(model)))


def put_clause(con, doc_id: str, clause: dict) -> None:
    clause = {**clause, "text": " ".join(s["text"] for s in clause["statements"]),
              "facets": sorted({f for s in clause["statements"] for f in s["facets"]}),
              "doc_id": doc_id}
    con.execute("INSERT INTO clauses VALUES(?,?,?)",
                (clause["id"], doc_id, json.dumps(clause, ensure_ascii=False)))
    con.execute("INSERT INTO clause_fts VALUES(?,?)",
                (clause["id"], f"{clause['framework']} {clause['ref']} {clause['title']} {clause['text']}"))


def clauses(framework: str | None = None, doc_id: str | None = None) -> list[dict]:
    with connect() as con:
        rows = [json.loads(r[0]) for r in con.execute("SELECT data FROM clauses ORDER BY rowid")]
    return [c for c in rows if (not framework or c["framework"] == framework)
            and (not doc_id or c["doc_id"] == doc_id)]


def clause(clause_id: str) -> dict | None:
    with connect() as con:
        row = con.execute("SELECT data FROM clauses WHERE id=?", (clause_id,)).fetchone()
    return json.loads(row[0]) if row else None


def frameworks() -> list[str]:
    return sorted({c["framework"] for c in clauses()})


def documents() -> list[dict]:
    with connect() as con:
        rows = con.execute("SELECT doc_id,name,framework,added_at FROM documents ORDER BY rowid").fetchall()
    return [dict(zip(("doc_id", "name", "framework", "added_at"), r)) for r in rows]


def search(query: str, limit: int = 10) -> list[dict]:
    """Full-text search (BM25). User words are quoted so they cannot become FTS operators."""
    words = [w for w in "".join(ch if ch.isalnum() else " " for ch in query).split() if len(w) > 1]
    if not words:
        return []
    match = " OR ".join(f'"{w}"*' for w in words)
    with connect() as con:
        ids = [r[0] for r in con.execute(
            "SELECT id FROM clause_fts WHERE clause_fts MATCH ? ORDER BY bm25(clause_fts) LIMIT ?",
            (match, limit))]
    return [clause(i) for i in ids]


def delete_document(doc_id: str) -> None:
    """Remove an uploaded document. The core knowledge base cannot be removed."""
    if doc_id == "core" or not any(d["doc_id"] == doc_id for d in documents()):
        raise ValueError("no such uploaded document")
    with connect() as con:
        con.execute("DELETE FROM clause_fts WHERE id IN (SELECT id FROM clauses WHERE doc_id=?)", (doc_id,))
        con.execute("DELETE FROM clauses WHERE doc_id=?", (doc_id,))
        con.execute("DELETE FROM documents WHERE doc_id=?", (doc_id,))
        for table, column in (("reviews", "item"), ("ai_mappings", "id")):
            con.execute(f"DELETE FROM {table} WHERE instr({column}, ?) > 0", (f"{doc_id}:",))


def review(item: str, status: str, reviewer: str, note: str) -> None:
    """A person's decision. Both a name and a reason are required."""
    if status not in ("approved", "rejected", "resolved"):
        raise ValueError("unknown status")
    if not reviewer.strip() or not note.strip():
        raise ValueError("reviewer name and reason are required")
    with connect() as con:
        con.execute("INSERT OR REPLACE INTO reviews VALUES(?,?,?,?,?)",
                    (item, status, reviewer.strip(), note.strip(), now()))


def reviews() -> dict[str, dict]:
    with connect() as con:
        return {r[0]: dict(zip(("status", "reviewer", "note", "at"), r[1:]))
                for r in con.execute("SELECT * FROM reviews")}
