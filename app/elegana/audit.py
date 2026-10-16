"""Tamper-evident, hash-chained audit log (SQLite).

Each record's hash covers the previous record's hash, so any edit, deletion or
reordering breaks the chain. Used by Core (household history) and by each node
(local records kept while offline, synchronized on reconnect).
"""
from __future__ import annotations

import threading
import time

from .crypto import canonical, sha256_hex

GENESIS = "0" * 64

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY,
  ts REAL NOT NULL,
  origin TEXT NOT NULL,
  event TEXT NOT NULL,
  data TEXT NOT NULL,
  prev TEXT NOT NULL,
  hash TEXT NOT NULL,
  synced INTEGER NOT NULL DEFAULT 0
);
"""


def record_hash(prev: str, seq: int, ts: float, origin: str, event: str, data: dict) -> str:
    return sha256_hex(prev.encode() + canonical(
        {"seq": seq, "ts": ts, "origin": origin, "event": event, "data": data}))


class AuditLog:
    def __init__(self, db, origin: str):
        self.db = db
        self.origin = origin
        self._lock = threading.RLock()
        db.executescript(SCHEMA)

    def append(self, event: str, data: dict, *, origin: str | None = None, ts: float | None = None) -> dict:
        with self._lock:
            return self._append(event, data, origin or self.origin, ts if ts is not None else time.time())

    def _append(self, event: str, data: dict, origin: str, ts: float) -> dict:
        row = self.db.execute("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        seq, prev = (row[0] + 1, row[1]) if row else (1, GENESIS)
        h = record_hash(prev, seq, ts, origin, event, data)
        self.db.execute("INSERT INTO audit(seq,ts,origin,event,data,prev,hash) VALUES (?,?,?,?,?,?,?)",
                        (seq, ts, origin, event, canonical(data).decode(), prev, h))
        self.db.commit()
        return {"seq": seq, "ts": ts, "origin": origin, "event": event, "data": data, "prev": prev, "hash": h}

    def records(self, unsynced_only: bool = False) -> list[dict]:
        import json
        q = "SELECT seq,ts,origin,event,data,prev,hash FROM audit"
        if unsynced_only:
            q += " WHERE synced=0"
        q += " ORDER BY seq"
        return [{"seq": s, "ts": t, "origin": o, "event": e, "data": json.loads(d), "prev": p, "hash": h}
                for s, t, o, e, d, p, h in self.db.execute(q)]

    def mark_synced(self, upto_seq: int) -> None:
        self.db.execute("UPDATE audit SET synced=1 WHERE seq<=?", (upto_seq,))
        self.db.commit()

    def verify(self) -> bool:
        return verify_chain(self.records())


def verify_chain(records: list[dict], start_prev: str = GENESIS) -> bool:
    prev = start_prev
    for r in records:
        if r["prev"] != prev:
            return False
        if record_hash(r["prev"], r["seq"], r["ts"], r["origin"], r["event"], r["data"]) != r["hash"]:
            return False
        prev = r["hash"]
    return True
