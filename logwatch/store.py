"""Everything LogWatch knows, in one SQLite file: the events in the common format, the alerts, the incidents, and
how far each log has been read. Events and alerts are only ever added to."""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone

SCHEMA = [
    "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    """CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, at TEXT NOT NULL, host TEXT NOT NULL, source TEXT NOT NULL, kind TEXT NOT NULL,
       user TEXT NOT NULL, ip TEXT NOT NULL, severity TEXT NOT NULL, message TEXT NOT NULL, details TEXT NOT NULL, raw TEXT NOT NULL, file TEXT,
       UNIQUE (at, host, kind, raw))""",
    "CREATE INDEX IF NOT EXISTS events_at ON events (at)",
    "CREATE INDEX IF NOT EXISTS events_who ON events (user, ip)",
    """CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY, key TEXT UNIQUE NOT NULL, rule TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL,
       detail TEXT NOT NULL, at TEXT NOT NULL, host TEXT, user TEXT, ip TEXT, events TEXT NOT NULL, found TEXT NOT NULL, incident_id INTEGER)""",
    """CREATE TABLE IF NOT EXISTS incidents (id INTEGER PRIMARY KEY, opened TEXT NOT NULL, first TEXT NOT NULL, last TEXT NOT NULL, severity TEXT NOT NULL,
       title TEXT NOT NULL, entities TEXT NOT NULL, rules TEXT NOT NULL, chain INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'open', closed TEXT, note TEXT)""",
]


def iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: str):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        with self.lock, self.db:
            for s in SCHEMA:
                self.db.execute(s)

    def q(self, sql: str, *args) -> list[dict]:
        with self.lock:
            rows = [dict(r) for r in self.db.execute(sql, args)]
        for r in rows:
            for k in ("details", "events", "entities", "rules"):
                if isinstance(r.get(k), str):
                    r[k] = json.loads(r[k])
        return rows

    def run(self, sql: str, *args) -> int:
        with self.lock, self.db:
            return self.db.execute(sql, args).lastrowid

    def add_events(self, events, file: str = "") -> int:
        """Store events, skipping ones already stored (the same log read twice). Returns how many were new."""
        with self.lock, self.db:
            before = self.db.total_changes
            self.db.executemany("""INSERT OR IGNORE INTO events (at, host, source, kind, user, ip, severity, message, details, raw, file)
                                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                                [(e.at, e.host, e.source, e.kind, e.user, e.ip, e.severity, e.message, json.dumps(e.details), e.raw, file) for e in events if e.at])
            return self.db.total_changes - before

    def add_alert(self, a) -> int | None:
        with self.lock, self.db:
            cur = self.db.execute("""INSERT OR IGNORE INTO alerts (key, rule, severity, title, detail, at, host, user, ip, events, found)
                                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                                  (a.key, a.rule, a.severity, a.title, a.detail, a.at, a.host, a.user, a.ip, json.dumps(a.events), iso()))
            return cur.lastrowid if cur.rowcount == 1 else None

    def meta(self, key: str, default=None):
        r = self.q("SELECT value FROM meta WHERE key = ?", key)
        return json.loads(r[0]["value"]) if r else default

    def set_meta(self, key: str, value) -> None:
        self.run("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", key, json.dumps(value))

    def close(self) -> None:
        self.db.close()
