"""Persistence layer: one SQLite file (Python standard library only).

Design, kept simple on purpose so it is easy to explain:
  * `docs`   - every business record (asset, finding, incident, risk, ...) is a
               JSON document addressed by (kind, id)
  * `events` - high-volume normalized telemetry, with indexed columns
  * `audit`  - append-only, hash-chained action log (see core/audit.py)
  * `outbox` - outbound API calls waiting for a peer that is down (E08 replay)
  * `seen`   - idempotency keys so a duplicate delivery is processed once
  * `meter`  - one row per AI call for FinOps (E05)

One connection guarded by one lock: correct first, and fast enough for a lab.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Callable, Iterable

from .ids import now_utc

SCHEMA = """
CREATE TABLE IF NOT EXISTS docs (
    kind TEXT NOT NULL, id TEXT NOT NULL, data TEXT NOT NULL,
    created_utc TEXT NOT NULL, updated_utc TEXT NOT NULL,
    PRIMARY KEY (kind, id)
);
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY, ts_utc TEXT NOT NULL, source TEXT, vendor TEXT,
    host_id TEXT, src_ip TEXT, dst_ip TEXT, user TEXT, action TEXT,
    run_id TEXT, entity TEXT, data TEXT NOT NULL, ingested_utc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_ts ON events (ts_utc);
CREATE INDEX IF NOT EXISTS events_entity ON events (entity, ts_utc);
CREATE INDEX IF NOT EXISTS events_run ON events (run_id);
CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, ts_utc TEXT NOT NULL, actor TEXT NOT NULL,
    role TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, detail TEXT NOT NULL,
    prev_hash TEXT NOT NULL, hash TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TABLE IF NOT EXISTS outbox (
    id TEXT PRIMARY KEY, peer TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL,
    body TEXT NOT NULL, status TEXT NOT NULL, attempts INTEGER NOT NULL,
    last_error TEXT, created_utc TEXT NOT NULL, updated_utc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS seen (
    key TEXT PRIMARY KEY, digest TEXT NOT NULL, first_utc TEXT NOT NULL, hits INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS meter (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts_utc TEXT NOT NULL, module TEXT NOT NULL,
    task TEXT NOT NULL, provider TEXT NOT NULL, tokens_in INTEGER NOT NULL,
    tokens_out INTEGER NOT NULL, cost_usd REAL NOT NULL, latency_ms REAL NOT NULL,
    run_id TEXT, note TEXT
);
"""


class Store:
    def __init__(self, path: str | Path = ":memory:") -> None:
        self.path = str(path)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        if self.path != ":memory:":
            self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.executescript(SCHEMA)

    # ------------------------------------------------------------------ docs
    def put(self, kind: str, doc_id: str, doc: dict) -> dict:
        """Insert or replace a document. Returns the stored document."""
        ts = now_utc()
        with self.lock:
            row = self.db.execute("SELECT created_utc FROM docs WHERE kind=? AND id=?", (kind, doc_id)).fetchone()
            created = row["created_utc"] if row else ts
            self.db.execute(
                "INSERT OR REPLACE INTO docs (kind, id, data, created_utc, updated_utc) VALUES (?,?,?,?,?)",
                (kind, doc_id, json.dumps(doc, separators=(",", ":")), created, ts))
        return doc

    def get(self, kind: str, doc_id: str) -> dict | None:
        with self.lock:
            row = self.db.execute("SELECT data FROM docs WHERE kind=? AND id=?", (kind, doc_id)).fetchone()
        return json.loads(row["data"]) if row else None

    def exists(self, kind: str, doc_id: str) -> bool:
        with self.lock:
            return self.db.execute("SELECT 1 FROM docs WHERE kind=? AND id=?", (kind, doc_id)).fetchone() is not None

    def delete(self, kind: str, doc_id: str | None = None) -> None:
        with self.lock:
            if doc_id is None:
                self.db.execute("DELETE FROM docs WHERE kind=?", (kind,))
            else:
                self.db.execute("DELETE FROM docs WHERE kind=? AND id=?", (kind, doc_id))

    def list(self, kind: str, where: Callable[[dict], bool] | None = None, **equals: Any) -> list[dict]:
        """All documents of a kind, oldest first. `equals` filters on top-level fields."""
        sql, args = "SELECT data FROM docs WHERE kind=?", [kind]
        for name, value in equals.items():
            sql += f" AND json_extract(data, '$.{name}') = ?"
            args.append(value)
        sql += " ORDER BY created_utc, rowid"
        with self.lock:
            rows = self.db.execute(sql, args).fetchall()
        docs = [json.loads(r["data"]) for r in rows]
        return [d for d in docs if where(d)] if where else docs

    def count(self, kind: str, **equals: Any) -> int:
        return len(self.list(kind, **equals))

    def update(self, kind: str, doc_id: str, change: Callable[[dict], None]) -> dict | None:
        """Read-modify-write under the lock so two threads cannot lose an update."""
        with self.lock:
            doc = self.get(kind, doc_id)
            if doc is None:
                return None
            change(doc)
            return self.put(kind, doc_id, doc)

    # ---------------------------------------------------------------- events
    def add_events(self, events: Iterable[dict]) -> int:
        ts = now_utc()
        rows = [(e["event_id"], e["timestamp_utc"], e.get("source"), e.get("vendor"), e.get("host_id"),
                 e.get("src_ip"), e.get("dst_ip"), e.get("user"), e.get("action"),
                 (e.get("labels") or {}).get("exercise_run_id"), e.get("entity"), json.dumps(e, separators=(",", ":")), ts)
                for e in events]
        with self.lock:
            cur = self.db.executemany("INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
            return cur.rowcount

    def events(self, since_utc: str | None = None, until_utc: str | None = None, run_id: str | None = None,
               limit: int = 5000, newest_first: bool = False, ids: list[str] | None = None,
               entity: str | None = None, source: str | None = None) -> list[dict]:
        sql, args = "SELECT data FROM events WHERE 1=1", []
        if since_utc:
            sql += " AND ts_utc >= ?"; args.append(since_utc)
        if until_utc:
            sql += " AND ts_utc <= ?"; args.append(until_utc)
        if run_id:
            sql += " AND run_id = ?"; args.append(run_id)
        if entity:
            sql += " AND entity = ?"; args.append(entity)
        if source:
            sql += " AND source = ?"; args.append(source)
        if ids is not None:
            sql += f" AND id IN ({','.join('?' * len(ids))})"; args.extend(ids)
        sql += f" ORDER BY ts_utc {'DESC' if newest_first else 'ASC'} LIMIT ?"
        args.append(limit)
        with self.lock:
            rows = self.db.execute(sql, args).fetchall()
        return [json.loads(r["data"]) for r in rows]

    def event_count(self) -> int:
        with self.lock:
            return self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    def clear_events(self) -> None:
        with self.lock:
            self.db.execute("DELETE FROM events")

    # ----------------------------------------------------------- idempotency
    def seen_before(self, key: str, digest: str) -> str:
        """Returns 'new', 'duplicate' (same content) or 'conflict' (same id, different content)."""
        with self.lock:
            row = self.db.execute("SELECT digest FROM seen WHERE key=?", (key,)).fetchone()
            if row is None:
                self.db.execute("INSERT INTO seen VALUES (?,?,?,1)", (key, digest, now_utc()))
                return "new"
            self.db.execute("UPDATE seen SET hits = hits + 1 WHERE key=?", (key,))
            return "duplicate" if row["digest"] == digest else "conflict"

    def forget(self, key: str) -> None:
        with self.lock:
            self.db.execute("DELETE FROM seen WHERE key=?", (key,))

    # ----------------------------------------------------------------- outbox
    def outbox_add(self, item_id: str, peer: str, method: str, path: str, body: dict) -> None:
        ts = now_utc()
        with self.lock:
            self.db.execute("INSERT OR IGNORE INTO outbox VALUES (?,?,?,?,?,?,?,?,?,?)",
                            (item_id, peer, method, path, json.dumps(body), "queued", 0, None, ts, ts))

    def outbox_list(self, status: str | None = None) -> list[dict]:
        sql = "SELECT * FROM outbox" + (" WHERE status=?" if status else "") + " ORDER BY created_utc"
        with self.lock:
            rows = self.db.execute(sql, (status,) if status else ()).fetchall()
        return [dict(r) | {"body": json.loads(r["body"])} for r in rows]

    def outbox_mark(self, item_id: str, status: str, error: str | None = None) -> None:
        with self.lock:
            self.db.execute("UPDATE outbox SET status=?, attempts=attempts+1, last_error=?, updated_utc=? WHERE id=?",
                            (status, error, now_utc(), item_id))

    # ------------------------------------------------------------------ meter
    def meter_add(self, module: str, task: str, provider: str, tokens_in: int, tokens_out: int,
                  cost_usd: float, latency_ms: float, run_id: str | None = None, note: str = "") -> None:
        with self.lock:
            self.db.execute(
                "INSERT INTO meter (ts_utc, module, task, provider, tokens_in, tokens_out, cost_usd, latency_ms, run_id, note)"
                " VALUES (?,?,?,?,?,?,?,?,?,?)",
                (now_utc(), module, task, provider, tokens_in, tokens_out, cost_usd, latency_ms, run_id, note))

    def meter_rows(self, since_utc: str | None = None, run_id: str | None = None) -> list[dict]:
        sql, args = "SELECT * FROM meter WHERE 1=1", []
        if since_utc:
            sql += " AND ts_utc >= ?"; args.append(since_utc)
        if run_id:
            sql += " AND run_id = ?"; args.append(run_id)
        with self.lock:
            return [dict(r) for r in self.db.execute(sql + " ORDER BY id", args).fetchall()]

    # --------------------------------------------------------------- settings
    def setting(self, name: str, default: Any = None) -> Any:
        doc = self.get("setting", name)
        return default if doc is None else doc["value"]

    def set_setting(self, name: str, value: Any) -> None:
        self.put("setting", name, {"name": name, "value": value})

    def close(self) -> None:
        with self.lock:
            self.db.close()
