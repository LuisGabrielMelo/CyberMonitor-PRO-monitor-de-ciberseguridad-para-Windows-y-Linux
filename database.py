"""Almacenamiento SQLite (seguro entre hilos)."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

from settings import SEVERITIES

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
    id INTEGER PRIMARY KEY, ts REAL NOT NULL, category TEXT NOT NULL, severity TEXT NOT NULL,
    source TEXT NOT NULL, username TEXT NOT NULL DEFAULT '', message TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '{}', dedup TEXT UNIQUE);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_cat ON events(category, ts);
CREATE TABLE IF NOT EXISTS alerts(
    id INTEGER PRIMARY KEY, ts REAL NOT NULL, last_ts REAL NOT NULL, severity TEXT NOT NULL,
    rule TEXT NOT NULL, title TEXT NOT NULL, message TEXT NOT NULL, key TEXT NOT NULL,
    count INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL DEFAULT 'nueva',
    details TEXT NOT NULL DEFAULT '{}');
CREATE INDEX IF NOT EXISTS idx_alerts_key ON alerts(key, last_ts);
CREATE TABLE IF NOT EXISTS known(kind TEXT, key TEXT, first_seen REAL, PRIMARY KEY(kind, key));
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


def _like(text: str) -> str:
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


class Database:
    def __init__(self, path: Path | str):
        self._lock = threading.RLock()
        self._known: set[tuple[str, str]] = set()
        self._conn = sqlite3.connect(str(path), check_same_thread=False, timeout=15)
        self._conn.row_factory = sqlite3.Row
        with self._lock, self._conn:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.executescript(SCHEMA)

    def _query(self, sql: str, params: tuple | list = ()) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, params).fetchall()]

    def _write(self, sql: str, params: tuple | list = ()) -> int:
        with self._lock, self._conn:
            return self._conn.execute(sql, params).rowcount

    # ---------------------------------------------------------------- eventos
    def add_event(self, category: str, severity: str, source: str, message: str,
                  username: str = "", details: dict | None = None, ts: float | None = None,
                  dedup: str | None = None) -> bool:
        """Inserta un evento. Devuelve False si ya existía (misma clave dedup)."""
        return self._write(
            "INSERT OR IGNORE INTO events(ts,category,severity,source,username,message,details,dedup)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (ts or time.time(), category, severity, source, username or "", message,
             json.dumps(details or {}, ensure_ascii=False, default=str), dedup)) == 1

    def events(self, category: str | None = None, severity: str | None = None,
               search: str = "", since: float | None = None, limit: int = 2000) -> list[dict]:
        where, params = [], []
        if category:
            where.append("category=?")
            params.append(category)
        if severity:
            where.append("severity=?")
            params.append(severity)
        if since:
            where.append("ts>=?")
            params.append(since)
        if search:
            where.append("(message LIKE ? ESCAPE '\\' OR username LIKE ? ESCAPE '\\'"
                         " OR source LIKE ? ESCAPE '\\')")
            params += [_like(search)] * 3
        clause = f"WHERE {' AND '.join(where)}" if where else ""
        return self._query(
            f"SELECT id,ts,category,severity,source,username,message,details FROM events {clause}"
            " ORDER BY ts DESC, id DESC LIMIT ?", params + [limit])

    def count_events(self, categories: tuple[str, ...], since: float) -> int:
        marks = ",".join("?" * len(categories))
        return self._query(f"SELECT COUNT(*) n FROM events WHERE category IN ({marks}) AND ts>=?",
                           [*categories, since])[0]["n"]

    # ---------------------------------------------------------------- alertas
    def upsert_alert(self, severity: str, rule: str, title: str, message: str, key: str,
                     details: dict, cooldown: float, now: float) -> tuple[int, bool]:
        """Agrupa repeticiones. Devuelve (id, requiere_notificación)."""
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT id,severity FROM alerts WHERE key=? AND last_ts>=? ORDER BY id DESC LIMIT 1",
                (key, now - cooldown)).fetchone()
            if row:
                escalated = SEVERITIES.index(severity) > SEVERITIES.index(row["severity"])
                self._conn.execute("UPDATE alerts SET count=count+1,last_ts=?,message=? WHERE id=?",
                                   (now, message, row["id"]))
                if escalated:
                    self._conn.execute("UPDATE alerts SET severity=?,status='nueva' WHERE id=?",
                                       (severity, row["id"]))
                return row["id"], escalated
            cur = self._conn.execute(
                "INSERT INTO alerts(ts,last_ts,severity,rule,title,message,key,details)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (now, now, severity, rule, title, message, key,
                 json.dumps(details, ensure_ascii=False, default=str)))
            return cur.lastrowid, True

    def alerts(self, status: str | None = None, severity: str | None = None,
               search: str = "", limit: int = 2000) -> list[dict]:
        where, params = [], []
        if status:
            where.append("status=?")
            params.append(status)
        if severity:
            where.append("severity=?")
            params.append(severity)
        if search:
            where.append("(title LIKE ? ESCAPE '\\' OR message LIKE ? ESCAPE '\\')")
            params += [_like(search)] * 2
        clause = f"WHERE {' AND '.join(where)}" if where else ""
        return self._query(f"SELECT * FROM alerts {clause} ORDER BY last_ts DESC, id DESC LIMIT ?",
                           params + [limit])

    def set_alert_status(self, ids: list[int], status: str) -> None:
        with self._lock, self._conn:
            self._conn.executemany("UPDATE alerts SET status=? WHERE id=?",
                                   [(status, i) for i in ids])

    def open_alert_counts(self, since: float = 0) -> dict[str, int]:
        counts = dict.fromkeys(SEVERITIES, 0)
        for row in self._query("SELECT severity, COUNT(*) n FROM alerts"
                               " WHERE status='nueva' AND last_ts>=? GROUP BY severity", (since,)):
            counts[row["severity"]] = row["n"]
        return counts

    # ------------------------------------------------------- línea base y meta
    def remember(self, kind: str, key: str) -> bool:
        """Registra un elemento conocido. True si es la primera vez que se ve."""
        if (kind, key) in self._known:
            return False
        added = self._write("INSERT OR IGNORE INTO known VALUES(?,?,?)",
                            (kind, key, time.time())) == 1
        self._known.add((kind, key))
        return added

    def get_meta(self, key: str, default=None):
        rows = self._query("SELECT value FROM meta WHERE key=?", (key,))
        return json.loads(rows[0]["value"]) if rows else default

    def set_meta(self, key: str, value) -> None:
        self._write("INSERT OR REPLACE INTO meta VALUES(?,?)", (key, json.dumps(value)))

    def purge(self, days: int) -> None:
        limit = time.time() - days * 86400
        self._write("DELETE FROM events WHERE ts<?", (limit,))
        self._write("DELETE FROM alerts WHERE last_ts<? AND status!='nueva'", (limit,))

    def close(self) -> None:
        with self._lock:
            self._conn.close()
