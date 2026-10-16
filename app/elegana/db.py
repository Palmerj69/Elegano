"""A SQLite connection that is safe to share between threads.

Every statement runs under one lock and its rows are fetched before the lock is
released, so concurrent callers never interleave on the same cursor.
"""
from __future__ import annotations

import sqlite3
import threading


class Result:
    def __init__(self, rows, lastrowid):
        self._rows = rows
        self.lastrowid = lastrowid

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return list(self._rows)

    def __iter__(self):
        return iter(self._rows)


class LockedDB:
    def __init__(self, path: str):
        self._conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=30)
        self._lock = threading.RLock()
        self.execute("PRAGMA journal_mode=WAL")

    def execute(self, sql: str, params=()):
        with self._lock:
            cur = self._conn.execute(sql, params)
            return Result(cur.fetchall(), cur.lastrowid)

    def executescript(self, sql: str):
        with self._lock:
            self._conn.executescript(sql)

    def commit(self):
        with self._lock:
            if self._conn.in_transaction:
                self._conn.commit()

    def close(self):
        with self._lock:
            self._conn.close()
