"""Seeker Core policy: registry, grants, stops and command handling.

This is the Prototype 0.1 policy core, rebuilt to Book Two v3.1. It keeps capability
declaration, verification, availability, permission and action outcome distinct:

  declared    the node's manifest lists the capability          (grants nothing)
  verified    the node proved its Seeker Certificate             (grants nothing)
  available   the node is connected now                          (grants nothing)
  observed    an outside monitor (e.g. Uptime Kuma) saw it up/down (grants nothing,
              can only take availability away, never give it)
  authorized  a valid, unexpired, unrevoked issuer-signed grant  (permission)
  outcome     evidence read back from the effect                 (confirmation)

Core is deterministic: no model calls, no reasoning. It decides with fixed rules and
then hands the command to an executor (in-process simulation or a remote node).
"""
from __future__ import annotations

import json
import re
import threading
import time
from pathlib import Path
from typing import Protocol

from . import authority, crypto
from .audit import AuditLog
from .authority import Denied
from .db import LockedDB

SCHEMA = """
CREATE TABLE IF NOT EXISTS nodes (
  node_id TEXT PRIMARY KEY, cert_serial TEXT, verified INTEGER NOT NULL DEFAULT 0,
  available INTEGER NOT NULL DEFAULT 0, last_seen REAL);
CREATE TABLE IF NOT EXISTS capabilities (
  node_id TEXT, module TEXT, capability TEXT, safety TEXT NOT NULL, declared_at REAL,
  PRIMARY KEY (node_id, module, capability));
CREATE TABLE IF NOT EXISTS grants (
  grant_id TEXT PRIMARY KEY, node_id TEXT, module TEXT, capability TEXT, token TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS commands (
  command_id TEXT PRIMARY KEY, payload_hash TEXT NOT NULL, node_id TEXT, module TEXT,
  capability TEXT, status TEXT NOT NULL, result TEXT, created REAL, finished REAL);
CREATE TABLE IF NOT EXISTS stops (scope TEXT PRIMARY KEY, set_at REAL, reason TEXT);
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS observations (
  target TEXT PRIMARY KEY, kind TEXT NOT NULL, status TEXT NOT NULL, response_ms INTEGER,
  observed_at REAL NOT NULL, source TEXT NOT NULL);
"""

# Observations: advisory reachability from an outside monitor. They are not authenticated
# like a node's mutual-TLS session, so they may only subtract: a fresh "down" makes a target
# unusable, but no observation can make anything available. Old observations expire to
# "unknown" so a dead monitor never freezes a stale picture in place.
OBSERVATION_STATUSES = ("up", "down", "pending", "maintenance")
OBSERVATION_KINDS = ("node", "service")
OBSERVATION_TTL = 180.0
TARGET_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
SOURCE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")


class Executor(Protocol):
    def execute(self, *, command_id: str, node_id: str, module: str, capability: str,
                params: dict, grant: dict, approval: dict | None) -> dict: ...


def scope_key(node_id: str = "*", module: str = "*", capability: str = "*") -> str:
    return f"{node_id}/{module}/{capability}"


class CorePolicy:
    def __init__(self, db_path: Path | str, issuer_cert, root_cert, executor: Executor | None = None):
        self.db = LockedDB(str(db_path))
        self.db.executescript(SCHEMA)
        self.lock = threading.RLock()
        self.audit = AuditLog(self.db, origin="seeker-core")
        self.issuer_cert = issuer_cert
        self.root_cert = root_cert
        self.executor = executor

    def close(self):
        self.db.close()

    # ---------- registry ----------

    def declare(self, node_id: str, module: str, capability: str, safety: str) -> None:
        if safety not in authority.SAFETY_FLOOR:
            raise ValueError("unknown safety class")
        with self.lock:
            self.db.execute("INSERT OR IGNORE INTO nodes(node_id) VALUES (?)", (node_id,))
            cur = self.db.execute("SELECT safety FROM capabilities WHERE node_id=? AND module=? AND capability=?",
                                  (node_id, module, capability)).fetchone()
            if cur and authority.TIERS[authority.SAFETY_FLOOR[safety]] < authority.TIERS[authority.SAFETY_FLOOR[cur[0]]]:
                # An update may never lower a capability's tier floor (Design Book, Autonomy).
                self.audit.append("declare_rejected_lower_safety",
                                  {"node": node_id, "module": module, "capability": capability})
                return
            self.db.execute("INSERT OR REPLACE INTO capabilities VALUES (?,?,?,?,?)",
                            (node_id, module, capability, safety, time.time()))
            self.audit.append("declared", {"node": node_id, "module": module,
                                           "capability": capability, "safety": safety})

    def set_verified(self, node_id: str, verified: bool, cert_serial: str | None = None) -> None:
        with self.lock:
            self.db.execute("INSERT OR IGNORE INTO nodes(node_id) VALUES (?)", (node_id,))
            self.db.execute("UPDATE nodes SET verified=?, cert_serial=COALESCE(?,cert_serial) WHERE node_id=?",
                            (int(verified), cert_serial, node_id))
            self.audit.append("verified" if verified else "unverified", {"node": node_id})

    def set_available(self, node_id: str, available: bool) -> None:
        with self.lock:
            self.db.execute("INSERT OR IGNORE INTO nodes(node_id) VALUES (?)", (node_id,))
            self.db.execute("UPDATE nodes SET available=?, last_seen=? WHERE node_id=?",
                            (int(available), time.time(), node_id))
            self.audit.append("available" if available else "unavailable", {"node": node_id})

    def declared(self, node_id: str | None = None) -> set[tuple[str, str]]:
        if node_id is None:
            rows = self.db.execute("SELECT module, capability FROM capabilities")
        else:
            rows = self.db.execute("SELECT module, capability FROM capabilities WHERE node_id=?", (node_id,))
        return {(m, c) for m, c in rows}

    def node_state(self, node_id: str) -> dict | None:
        r = self.db.execute("SELECT verified, available, cert_serial FROM nodes WHERE node_id=?",
                            (node_id,)).fetchone()
        return None if r is None else {"verified": bool(r[0]), "available": bool(r[1]), "cert_serial": r[2]}

    # ---------- observations (advisory availability, subtract-only) ----------

    def observe(self, source: str, target: str, kind: str, status: str,
                response_ms: int | None = None, at: float | None = None) -> bool:
        """Record one outside observation. Returns True if the status changed.
        Only changes are audited, so a monitor polling every 30 s doesn't flood the chain."""
        if not isinstance(source, str) or not SOURCE_RE.match(source):
            raise Denied("malformed_observation_source")
        if not isinstance(target, str) or not TARGET_RE.match(target):
            raise Denied("malformed_observation_target")
        if kind not in OBSERVATION_KINDS:
            raise Denied("unknown_observation_kind")
        if status not in OBSERVATION_STATUSES:
            raise Denied("unknown_observation_status")
        if response_ms is not None and (not isinstance(response_ms, int) or response_ms < 0):
            response_ms = None
        at = time.time() if at is None else at
        with self.lock:
            row = self.db.execute("SELECT status, observed_at FROM observations WHERE target=?",
                                  (target,)).fetchone()
            was = row[0] if row and at - row[1] <= OBSERVATION_TTL else None
            self.db.execute("INSERT OR REPLACE INTO observations VALUES (?,?,?,?,?,?)",
                            (target, kind, status, response_ms, at, source))
            if was != status:
                self.audit.append("observed", {"target": target, "kind": kind, "status": status,
                                               "was": was or "unknown", "source": source})
                return True
        return False

    def observation(self, target: str, at: float | None = None) -> str:
        """Fresh observed status for a target, or "unknown" if never seen or expired."""
        at = time.time() if at is None else at
        row = self.db.execute("SELECT status, observed_at FROM observations WHERE target=?",
                              (target,)).fetchone()
        return row[0] if row and at - row[1] <= OBSERVATION_TTL else "unknown"

    def availability(self, at: float | None = None) -> dict:
        """What the Router reads before choosing a model or node.
        usable = Core's own availability (nodes) AND not freshly observed down."""
        at = time.time() if at is None else at
        out: dict[str, dict] = {}
        for t, kind, status, ms, obs_at, src in self.db.execute(
                "SELECT target, kind, status, response_ms, observed_at, source FROM observations"):
            fresh = at - obs_at <= OBSERVATION_TTL
            out[t] = {"kind": kind, "observed": status if fresh else "unknown", "response_ms": ms if fresh else None,
                      "observed_at": obs_at, "source": src}
        for n, v, a in self.db.execute("SELECT node_id, verified, available FROM nodes"):
            e = out.setdefault(n, {"kind": "node", "observed": "unknown", "response_ms": None,
                                   "observed_at": None, "source": None})
            e["kind"] = "node"
            e["core_available"] = bool(v) and bool(a)
        for e in out.values():
            not_down = e["observed"] not in ("down", "maintenance")
            if e["kind"] == "node" and "core_available" in e:
                e["usable"] = e["core_available"] and not_down
            else:  # a service Core has no session with: only the monitor can speak for it
                e["usable"] = e["observed"] == "up"
        return out

    # ---------- grants and revocations ----------

    def import_grant(self, token: dict) -> dict:
        """Core can store and check grants, but cannot create them."""
        g = crypto.verify_obj(self.issuer_cert.public_key(), token)
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO grants VALUES (?,?,?,?,?)",
                            (g["grant_id"], g["node_id"], g["module"], g["capability"], json.dumps(token)))
            self.audit.append("grant_imported", {k: g[k] for k in
                                                 ("grant_id", "node_id", "module", "capability", "tier", "expires_at")})
        return g

    def grants_for(self, node_id: str) -> list[dict]:
        return [json.loads(t) for (t,) in self.db.execute("SELECT token FROM grants WHERE node_id=?", (node_id,))]

    def import_revocations(self, signed: dict) -> dict:
        r = authority.check_revocations(signed, self.issuer_cert)
        with self.lock:
            cur = self.revocations()
            if cur and cur["payload"]["seq"] > r["seq"]:
                raise Denied("revocation_list_older_than_current")
            self.db.execute("INSERT OR REPLACE INTO kv VALUES ('revocations', ?)", (json.dumps(signed),))
            self.audit.append("revocations_imported", {"seq": r["seq"], "grants": r["grants"], "certs": r["certs"]})
        return r

    def revocations(self) -> dict | None:
        row = self.db.execute("SELECT v FROM kv WHERE k='revocations'").fetchone()
        return json.loads(row[0]) if row else None

    def _revoked(self) -> tuple[set[str], set[str]]:
        r = self.revocations()
        if not r:
            return set(), set()
        return set(r["payload"]["grants"]), set(r["payload"]["certs"])

    def cert_revoked(self, serial: str) -> bool:
        return serial in self._revoked()[1]

    # ---------- stops (always allowed, persisted, survive restart) ----------

    def set_stop(self, node_id="*", module="*", capability="*", reason="owner stop") -> None:
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO stops VALUES (?,?,?)",
                            (scope_key(node_id, module, capability), time.time(), reason))
            self.audit.append("stop_set", {"scope": scope_key(node_id, module, capability), "reason": reason})

    def clear_stop(self, node_id="*", module="*", capability="*") -> None:
        with self.lock:
            self.db.execute("DELETE FROM stops WHERE scope=?", (scope_key(node_id, module, capability),))
            self.audit.append("stop_cleared", {"scope": scope_key(node_id, module, capability)})

    def stops_for(self, node_id: str) -> list[dict]:
        """Stops in force for this node (its own and household-wide), sent on every reconnect
        so a stop set while the node was offline reaches the device itself."""
        out = []
        for scope, reason in self.db.execute("SELECT scope, reason FROM stops ORDER BY scope"):
            n, module, capability = scope.split("/", 2)
            if n in (node_id, "*"):
                out.append({"module": module, "capability": capability, "reason": reason or ""})
        return out

    def stopped(self, node_id: str, module: str, capability: str) -> bool:
        scopes = [scope_key(), scope_key(node_id), scope_key(node_id, module),
                  scope_key(node_id, module, capability)]
        q = "SELECT 1 FROM stops WHERE scope IN (%s)" % ",".join("?" * len(scopes))
        return self.db.execute(q, scopes).fetchone() is not None

    # ---------- commands ----------

    def submit(self, command_id: str, node_id: str, module: str, capability: str,
               params: dict | None = None, approval: dict | None = None) -> dict:
        params = params or {}
        phash = crypto.payload_hash(node_id, module, capability, params)

        # 1. Idempotency: reserve the ID atomically.
        with self.lock:
            row = self.db.execute("SELECT payload_hash, status, result FROM commands WHERE command_id=?",
                                  (command_id,)).fetchone()
            if row is None:
                self.db.execute("INSERT INTO commands VALUES (?,?,?,?,?,?,?,?,?)",
                                (command_id, phash, node_id, module, capability, "pending", None, time.time(), None))
                owner = True
            else:
                owner = False
        if not owner:
            if row[0] != phash:
                self.audit.append("command_id_reuse_rejected", {"command_id": command_id})
                return {"command_id": command_id, "status": "rejected", "reason": "command_id_reused_with_different_contents"}
            return self._await_stored(command_id)

        # 2. Deterministic checks. Every denial is stored and never retried.
        try:
            grant = self._authorize(node_id, module, capability, command_id, phash, approval)
        except Denied as d:
            return self._finish(command_id, {"command_id": command_id, "status": "denied", "reason": d.reason})

        # 3. Execute. An unknown outcome stays unknown; Core never blindly retries.
        if self.executor is None:
            return self._finish(command_id, {"command_id": command_id, "status": "denied", "reason": "no_executor"})
        try:
            res = self.executor.execute(command_id=command_id, node_id=node_id, module=module,
                                        capability=capability, params=params, grant=grant, approval=approval)
        except Exception as e:
            res = {"status": "uncertain", "reason": f"executor_error: {type(e).__name__}"}
        res = {"command_id": command_id, **res}
        return self._finish(command_id, res)

    def _authorize(self, node_id, module, capability, command_id, phash, approval) -> dict:
        if self.stopped(node_id, module, capability):
            raise Denied("safety_stop_active")
        ns = self.node_state(node_id)
        if ns is None:
            raise Denied("unknown_node")
        cap = self.db.execute("SELECT safety FROM capabilities WHERE node_id=? AND module=? AND capability=?",
                              (node_id, module, capability)).fetchone()
        if cap is None:
            raise Denied("capability_not_declared")
        if not ns["verified"]:
            raise Denied("node_not_verified")
        if ns["cert_serial"] and self.cert_revoked(ns["cert_serial"]):
            raise Denied("node_certificate_revoked")
        if not ns["available"]:
            raise Denied("node_unavailable")
        if self.observation(node_id) in ("down", "maintenance"):
            raise Denied("node_observed_down")   # subtract-only: never the reason anything runs
        floor = authority.SAFETY_FLOOR[cap[0]]
        revoked_grants, _ = self._revoked()
        last = Denied("no_grant")
        for (tok,) in self.db.execute("SELECT token FROM grants WHERE node_id=? AND module=? AND capability=?",
                                      (node_id, module, capability)).fetchall():
            token = json.loads(tok)
            try:
                g = authority.check_grant(token, self.issuer_cert, node_id=node_id, module=module,
                                          capability=capability, floor=floor, revoked_grants=revoked_grants)
            except Denied as d:
                last = d
                continue
            if g["tier"] == "A3":
                authority.check_approval(approval, self.root_cert, kind="execute", node_id=node_id,
                                         module=module, capability=capability, command_id=command_id, phash=phash)
            return token
        raise last

    def _finish(self, command_id: str, res: dict) -> dict:
        with self.lock:
            self.db.execute("UPDATE commands SET status=?, result=?, finished=? WHERE command_id=?",
                            (res["status"], json.dumps(res), time.time(), command_id))
            self.audit.append("command_" + res["status"], res)
        return res

    def _await_stored(self, command_id: str, timeout: float = 30.0) -> dict:
        end = time.time() + timeout
        while time.time() < end:
            row = self.db.execute("SELECT status, result FROM commands WHERE command_id=?", (command_id,)).fetchone()
            if row and row[0] != "pending":
                res = json.loads(row[1])
                return {**res, "duplicate": True}
            time.sleep(0.01)
        return {"command_id": command_id, "status": "uncertain", "reason": "still_pending", "duplicate": True}

    def status(self) -> dict:
        nodes = {n: {"verified": bool(v), "available": bool(a), "cert_serial": s}
                 for n, s, v, a in self.db.execute("SELECT node_id, cert_serial, verified, available FROM nodes")}
        caps = [dict(zip(("node_id", "module", "capability", "safety"), r))
                for r in self.db.execute("SELECT node_id, module, capability, safety FROM capabilities")]
        stops = [r[0] for r in self.db.execute("SELECT scope FROM stops")]
        return {"nodes": nodes, "capabilities": caps, "stops": stops,
                "availability": self.availability(), "audit_chain_ok": self.audit.verify()}
