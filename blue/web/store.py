"""The database file of the Blue web application (SQLite, no server needed)."""
import json
import sqlite3
import threading
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS imports(
  id INTEGER PRIMARY KEY, at TEXT NOT NULL, source TEXT NOT NULL, name TEXT NOT NULL, provenance TEXT NOT NULL,
  sha256 TEXT NOT NULL, events INTEGER NOT NULL, bad INTEGER NOT NULL, skipped INTEGER NOT NULL,
  errors TEXT NOT NULL, run_ids TEXT NOT NULL, UNIQUE(sha256, source));
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, import_id INTEGER NOT NULL REFERENCES imports(id), timestamp_utc TEXT NOT NULL,
  source TEXT NOT NULL, provenance TEXT NOT NULL, event_type TEXT NOT NULL, hostname TEXT, host_id TEXT,
  src_ip TEXT, dst_ip TEXT, user TEXT, process TEXT, mitre_hint TEXT, raw_log TEXT NOT NULL, attributes TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_time ON events(timestamp_utc);
CREATE INDEX IF NOT EXISTS events_raw ON events(raw_log);
CREATE TABLE IF NOT EXISTS alerts(
  id TEXT PRIMARY KEY, alert_type TEXT NOT NULL, detector TEXT NOT NULL, technique TEXT NOT NULL,
  severity TEXT NOT NULL, hostname TEXT NOT NULL, tier INTEGER NOT NULL, src_ip TEXT, score REAL NOT NULL, first_event_at TEXT NOT NULL,
  detected_at TEXT NOT NULL, provenance TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'new',
  note TEXT NOT NULL DEFAULT '', current INTEGER NOT NULL DEFAULT 1, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS windows(
  id INTEGER PRIMARY KEY, src_ip TEXT NOT NULL, window_start TEXT NOT NULL, provenance TEXT NOT NULL,
  score REAL NOT NULL, features TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS incidents(
  id TEXT PRIMARY KEY, alert_id TEXT NOT NULL UNIQUE REFERENCES alerts(id), created_at TEXT NOT NULL,
  status TEXT NOT NULL, severity TEXT NOT NULL, hostname TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
  brief TEXT NOT NULL, data TEXT NOT NULL, sent_data TEXT, sent_at TEXT);
CREATE TABLE IF NOT EXISTS evidence(
  id INTEGER PRIMARY KEY, incident_id TEXT NOT NULL REFERENCES incidents(id), timestamp_utc TEXT NOT NULL,
  source TEXT NOT NULL, raw_log TEXT NOT NULL, sha256 TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, at TEXT NOT NULL, role TEXT NOT NULL, name TEXT NOT NULL, action TEXT NOT NULL,
  target TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


class Store:
    """One connection behind one lock: enough for a small team, and no change can overtake another.

    `with store.lock, store.db:` is one transaction; an error undoes all of it.
    """

    def __init__(self, folder: Path):
        folder.mkdir(parents=True, exist_ok=True)
        self.path = folder / "blue.db"
        self.lock = threading.RLock()
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.executescript(SCHEMA)

    def all(self, sql: str, *values) -> list[dict]:
        with self.lock:
            return [dict(row) for row in self.db.execute(sql, values)]

    def one(self, sql: str, *values) -> dict | None:
        with self.lock:
            row = self.db.execute(sql, values).fetchone()
        return dict(row) if row else None

    def count(self, sql: str, *values) -> int:
        with self.lock:
            return self.db.execute(sql, values).fetchone()[0]

    def insert(self, table: str, row: dict, replace: bool = False) -> int:
        """Names come from our code only; values are always parameters."""
        sql = (f"INSERT {'OR REPLACE ' if replace else ''}INTO {table}({', '.join(row)}) "
               f"VALUES ({', '.join('?' * len(row))})")
        return self.db.execute(sql, tuple(row.values())).lastrowid

    def setting(self, key: str, default):
        row = self.one("SELECT value FROM settings WHERE key = ?", key)
        return json.loads(row["value"]) if row else default

    def set(self, key: str, value) -> None:
        self.insert("settings", {"key": key, "value": json.dumps(value)}, replace=True)
