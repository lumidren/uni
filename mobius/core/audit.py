"""Tamper-evident, append-only audit log (M01-06, E04-01).

How it works, in three sentences:
  1. Every entry stores the hash of the entry before it (a hash chain).
  2. The entry's own hash covers its content plus that previous hash.
  3. Changing or deleting any old entry breaks every hash after it, and
     `verify()` reports the first broken sequence number.

The database also refuses UPDATE and DELETE on the table (see store.py), so
tampering needs direct file access, and even then it is detected.
"""
from __future__ import annotations

import hashlib
import json

from .ids import now_utc
from .store import Store

GENESIS = "0" * 64


def _digest(prev_hash: str, ts: str, actor: str, role: str, action: str, target: str, detail: str) -> str:
    body = json.dumps([prev_hash, ts, actor, role, action, target, detail], separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()


class AuditLog:
    def __init__(self, store: Store) -> None:
        self.store = store

    def record(self, actor: str, role: str, action: str, target: str = "", detail: dict | None = None) -> dict:
        detail_json = json.dumps(detail or {}, separators=(",", ":"), sort_keys=True, default=str)
        ts = now_utc()
        with self.store.lock:
            row = self.store.db.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            prev_hash = row["hash"] if row else GENESIS
            entry_hash = _digest(prev_hash, ts, actor, role, action, target, detail_json)
            cur = self.store.db.execute(
                "INSERT INTO audit (ts_utc, actor, role, action, target, detail, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?)",
                (ts, actor, role, action, target, detail_json, prev_hash, entry_hash))
        return {"seq": cur.lastrowid, "ts_utc": ts, "actor": actor, "role": role, "action": action,
                "target": target, "hash": entry_hash}

    def entries(self, limit: int = 200, actor: str | None = None, action_prefix: str | None = None) -> list[dict]:
        sql, args = "SELECT * FROM audit WHERE 1=1", []
        if actor:
            sql += " AND actor = ?"; args.append(actor)
        if action_prefix:
            sql += " AND action LIKE ?"; args.append(action_prefix + "%")
        sql += " ORDER BY seq DESC LIMIT ?"
        args.append(limit)
        with self.store.lock:
            rows = self.store.db.execute(sql, args).fetchall()
        return [dict(r) | {"detail": json.loads(r["detail"])} for r in rows]

    def verify(self) -> dict:
        """Recompute the whole chain. Returns ok=False and the first bad entry if anything changed."""
        with self.store.lock:
            rows = self.store.db.execute("SELECT * FROM audit ORDER BY seq").fetchall()
        prev_hash = GENESIS
        for r in rows:
            expected = _digest(prev_hash, r["ts_utc"], r["actor"], r["role"], r["action"], r["target"], r["detail"])
            if r["prev_hash"] != prev_hash or r["hash"] != expected:
                return {"ok": False, "entries": len(rows), "broken_at_seq": r["seq"],
                        "reason": "entry content or its link to the previous entry was changed"}
            prev_hash = r["hash"]
        return {"ok": True, "entries": len(rows), "head_hash": prev_hash}
