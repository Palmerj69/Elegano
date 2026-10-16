"""Simulated Seed Node — a separate process with its own identity, rules and records.

The node never trusts Core blindly (baseline section 7). Before any effect it checks,
against its own pinned root and issuer certificates:
  - it has received a current, issuer-signed revocation list this session
  - the command ID has not been used for different contents
  - no local safety stop covers the capability
  - the capability is in its own manifest and its certificate allows the module
  - an issuer-signed grant for exactly this node/module/capability, unexpired,
    unrevoked, at or above the manifest's safety floor, within the tier's lifetime cap
  - for A3, an owner approval signed by a root-issued owner certificate, bound to
    this command ID and payload
When a grant expires the capability enters its safe operating mode. Reconnecting
does not restore it; only a new grant does.
"""
from __future__ import annotations

import asyncio
import json
import sqlite3
import ssl
import time
from pathlib import Path

from . import authority, crypto, wire
from .audit import AuditLog
from .authority import Denied

MANIFEST = {
    "node_type": "simulated",
    "modules": [
        {"id": "sim.recorder", "capabilities": [{"name": "record_entry", "safety": "none"}]},
        {"id": "sim.actuator", "capabilities": [{"name": "pulse", "safety": "safety-critical"}]},
    ],
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS commands (command_id TEXT PRIMARY KEY, payload_hash TEXT NOT NULL,
  status TEXT NOT NULL, result TEXT NOT NULL, ts REAL);
CREATE TABLE IF NOT EXISTS entries (id INTEGER PRIMARY KEY AUTOINCREMENT, command_id TEXT UNIQUE,
  text TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS pulses (id INTEGER PRIMARY KEY AUTOINCREMENT, command_id TEXT UNIQUE,
  duration_ms INTEGER, ts REAL);
CREATE TABLE IF NOT EXISTS stops (scope TEXT PRIMARY KEY, ts REAL, reason TEXT);
CREATE TABLE IF NOT EXISTS grants (grant_id TEXT PRIMARY KEY, module TEXT, capability TEXT, token TEXT);
CREATE TABLE IF NOT EXISTS cap_state (cap TEXT PRIMARY KEY, state TEXT, since REAL);
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);
"""


def manifest_caps(manifest=MANIFEST) -> dict[tuple[str, str], str]:
    return {(m["id"], c["name"]): c["safety"] for m in manifest["modules"] for c in m["capabilities"]}


class NodeRuntime:
    """All node decisions. Transport-independent so it can be tested directly."""

    def __init__(self, node_dir: Path | str, manifest=MANIFEST):
        self.dir = Path(node_dir)
        self.key = crypto.load_key(self.dir / "node.key")
        self.cert = crypto.load_cert(self.dir / "node.crt")
        self.issuer_cert = crypto.load_cert(self.dir / "issuer.crt")
        self.root_cert = crypto.load_cert(self.dir / "root.crt")
        # Local pins must chain: issuer from root, node cert from issuer.
        crypto.verify_issued_by(self.issuer_cert, self.root_cert)
        crypto.verify_issued_by(self.cert, self.issuer_cert)
        self.node_id = crypto.common_name(self.cert)
        self.allowed_modules = crypto.cert_modules(self.cert)
        self.manifest = manifest
        self.caps = manifest_caps(manifest)
        self.db = sqlite3.connect(str(self.dir / "node.db"), check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        self.audit = AuditLog(self.db, origin=self.node_id)
        self.session_revocations_ok = False

    # ---------- session ----------

    def begin_session(self) -> None:
        """Called on every (re)connect: nothing runs until revocations are re-checked."""
        self.session_revocations_ok = False
        self.audit.append("session_started", {})

    def end_session(self) -> None:
        self.session_revocations_ok = False
        self.audit.append("session_ended", {})

    def hello(self) -> dict:
        return {"type": "hello", "node_id": self.node_id, "manifest": self.manifest,
                "audit": self.audit.records(unsynced_only=True)}

    def accept_hello_ack(self, msg: dict, core_cert) -> None:
        if crypto.cert_role(core_cert) != "core":
            raise Denied("peer_is_not_core")
        self.accept_revocations(msg["revocations"])
        if crypto.serial_hex(core_cert) in self._revoked()[1]:
            raise Denied("core_certificate_revoked")
        # Stops set while this node was offline: apply them before taking any grant, so outputs
        # are cut and the stop is persisted locally before anything can run.
        for s in msg.get("stops", []):
            module, capability = s.get("module", "*"), s.get("capability", "*")
            if self.db.execute("SELECT 1 FROM stops WHERE scope=?",
                               (authority.node_scope(module, capability),)).fetchone():
                continue  # already held locally
            r = self.handle_stop({"module": module, "capability": capability, "reason": s.get("reason", "")})
            if r["status"] != "stopped":
                self.audit.append("reconnect_stop_not_applied", {"stop": s, "result": r})
        for tok in msg.get("grants", []):
            self.accept_grant(tok)
        if msg.get("audit_synced_upto"):
            self.audit.mark_synced(int(msg["audit_synced_upto"]))
        self.sweep()

    def accept_revocations(self, signed: dict) -> None:
        r = authority.check_revocations(signed, self.issuer_cert)
        row = self.db.execute("SELECT v FROM kv WHERE k='revocations'").fetchone()
        if row and json.loads(row[0])["payload"]["seq"] > r["seq"]:
            raise Denied("revocation_list_rollback")
        self.db.execute("INSERT OR REPLACE INTO kv VALUES ('revocations', ?)", (json.dumps(signed),))
        self.session_revocations_ok = True
        self.audit.append("revocations_checked", {"seq": r["seq"]})

    def _revoked(self) -> tuple[set[str], set[str]]:
        row = self.db.execute("SELECT v FROM kv WHERE k='revocations'").fetchone()
        if not row:
            return set(), set()
        p = json.loads(row[0])["payload"]
        return set(p["grants"]), set(p["certs"])

    def accept_grant(self, token: dict) -> bool:
        try:
            g = crypto.verify_obj(self.issuer_cert.public_key(), token)
        except ValueError:
            self.audit.append("grant_rejected", {"reason": "grant_signature_invalid"})
            return False
        if g.get("node_id") != self.node_id or g.get("type") != "grant":
            self.audit.append("grant_rejected", {"reason": "grant_not_for_this_node"})
            return False
        self.db.execute("INSERT OR REPLACE INTO grants VALUES (?,?,?,?)",
                        (g["grant_id"], g["module"], g["capability"], json.dumps(token)))
        self.audit.append("grant_received", {"grant_id": g["grant_id"], "capability": f'{g["module"]}.{g["capability"]}',
                                             "tier": g["tier"], "expires_at": g["expires_at"]})
        self.sweep()
        return True

    # ---------- authority ----------

    def _valid_grant(self, module: str, capability: str, at: float | None = None) -> dict:
        floor = authority.SAFETY_FLOOR[self.caps[(module, capability)]]
        revoked, _ = self._revoked()
        last = Denied("no_grant")
        for (tok,) in self.db.execute("SELECT token FROM grants WHERE module=? AND capability=?",
                                      (module, capability)).fetchall():
            try:
                return authority.check_grant(json.loads(tok), self.issuer_cert, node_id=self.node_id,
                                             module=module, capability=capability, floor=floor,
                                             revoked_grants=revoked, at=at)
            except Denied as d:
                last = d
        raise last

    def _stopped(self, module: str, capability: str) -> bool:
        scopes = ["*", module, f"{module}/{capability}"]
        return self.db.execute("SELECT 1 FROM stops WHERE scope IN (?,?,?)", scopes).fetchone() is not None

    def sweep(self, at: float | None = None) -> dict[str, str]:
        """Recompute each capability's state; enter safe mode when authority lapses."""
        states = {}
        for (module, capability) in self.caps:
            key = f"{module}.{capability}"
            had = self.db.execute("SELECT 1 FROM grants WHERE module=? AND capability=?",
                                  (module, capability)).fetchone()
            if self._stopped(module, capability):
                state = "stopped"
            else:
                try:
                    self._valid_grant(module, capability, at)
                    state = "authorized"
                except Denied:
                    state = "safe_mode" if had else "no_grant"
            prev = self.db.execute("SELECT state FROM cap_state WHERE cap=?", (key,)).fetchone()
            if not prev or prev[0] != state:
                self.db.execute("INSERT OR REPLACE INTO cap_state VALUES (?,?,?)", (key, state, time.time()))
                if state in ("safe_mode", "stopped"):
                    self._safe_response(module, capability)
                self.audit.append("capability_state", {"capability": key, "state": state})
            states[key] = state
        return states

    def _safe_response(self, module: str, capability: str) -> None:
        """Device-specific safe response. For the simulated actuator: output off."""
        if module == "sim.actuator":
            self.db.execute("INSERT OR REPLACE INTO kv VALUES ('actuator_output','off')")

    # ---------- commands ----------

    def handle_command(self, msg: dict) -> dict:
        cid, module, capability = msg["id"], msg["module"], msg["capability"]
        params = msg.get("params") or {}
        phash = crypto.payload_hash(self.node_id, module, capability, params)

        row = self.db.execute("SELECT payload_hash, result FROM commands WHERE command_id=?", (cid,)).fetchone()
        if row:
            if row[0] != phash:
                self.audit.append("command_rejected", {"command_id": cid, "reason": "command_id_reused_with_different_contents"})
                return {"status": "rejected", "reason": "command_id_reused_with_different_contents"}
            return {**json.loads(row[1]), "duplicate": True}

        try:
            if not self.session_revocations_ok:
                raise Denied("revocations_not_checked_this_session")
            if (module, capability) not in self.caps:
                raise Denied("capability_not_in_node_manifest")
            if module not in self.allowed_modules:
                raise Denied("module_not_allowed_by_node_certificate")
            if self._stopped(module, capability):
                raise Denied("local_safety_stop_active")
            # The node uses its own grant store; a grant attached by Core is accepted only if it verifies.
            if msg.get("grant"):
                self.accept_grant(msg["grant"])
            g = self._valid_grant(module, capability)
            if g["tier"] == "A3":
                authority.check_approval(msg.get("approval"), self.root_cert, kind="execute",
                                         node_id=self.node_id, module=module, capability=capability,
                                         command_id=cid, phash=phash)
            result = self._execute(cid, phash, module, capability, params)
        except Denied as d:
            result = {"status": "denied", "reason": d.reason}
            self.db.execute("INSERT OR IGNORE INTO commands VALUES (?,?,?,?,?)",
                            (cid, phash, "denied", json.dumps(result), time.time()))
        self.audit.append("command_" + result["status"], {"command_id": cid, "capability": f"{module}.{capability}",
                                                           **{k: v for k, v in result.items() if k != "status"}})
        return result

    def _execute(self, cid, phash, module, capability, params) -> dict:
        """Effect and command record are written in one transaction, then read back."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if (module, capability) == ("sim.recorder", "record_entry"):
                text = str(params.get("text", ""))[:500]
                cur = self.db.execute("INSERT INTO entries(command_id,text,ts) VALUES (?,?,?)", (cid, text, time.time()))
                eid = cur.lastrowid
                back = self.db.execute("SELECT id, text FROM entries WHERE id=?", (eid,)).fetchone()
                evidence = {"entry_id": back[0], "readback_sha256": crypto.sha256_hex(back[1].encode())}
            elif (module, capability) == ("sim.actuator", "pulse"):
                ms = int(params.get("duration_ms", 100))
                if not 1 <= ms <= 1000:
                    raise Denied("pulse_duration_outside_local_safety_limit")
                cur = self.db.execute("INSERT INTO pulses(command_id,duration_ms,ts) VALUES (?,?,?)", (cid, ms, time.time()))
                back = self.db.execute("SELECT id, duration_ms FROM pulses WHERE id=?", (cur.lastrowid,)).fetchone()
                evidence = {"pulse_id": back[0], "duration_ms": back[1], "output_after": "off"}
            else:
                raise Denied("no_handler")
            result = {"status": "confirmed", "evidence": evidence}
            self.db.execute("INSERT INTO commands VALUES (?,?,?,?,?)",
                            (cid, phash, "confirmed", json.dumps(result), time.time()))
            self.db.execute("COMMIT")
            return result
        except Exception:
            self.db.execute("ROLLBACK")
            raise

    def _scope_from(self, msg: dict) -> tuple[str, str]:
        """Structured fields only. The node never splits scope strings."""
        module, capability = msg.get("module", "*"), msg.get("capability", "*")
        return authority.resolve_scope(module, capability, set(self.caps))

    def handle_stop(self, msg: dict) -> dict:
        """Stopping is always allowed from an authenticated Core, but only for a real target.

        Order: refuse unknown targets loudly, cut outputs first, then persist and read back.
        """
        try:
            module, capability = self._scope_from(msg)
        except Denied as d:
            self.audit.append("stop_rejected", {"module": msg.get("module"), "capability": msg.get("capability"),
                                                "reason": d.reason})
            return {"status": "rejected", "reason": d.reason}
        scope = authority.node_scope(module, capability)
        for (m, c) in self.caps:  # safe response before anything else
            if module == "*" or (m == module and capability in ("*", c)):
                self._safe_response(m, c)
        try:
            self.db.execute("INSERT OR REPLACE INTO stops VALUES (?,?,?)", (scope, time.time(), msg.get("reason", "")))
            if not self.db.execute("SELECT 1 FROM stops WHERE scope=?", (scope,)).fetchone():
                raise RuntimeError("stop not persisted")
        except Exception as e:
            self.audit.append("stop_storage_failed", {"scope": scope, "error": type(e).__name__})
            return {"status": "stop_storage_failed", "reason": "outputs cut, but the stop may not survive a restart"}
        self.audit.append("stop_set", {"scope": scope})
        self.sweep()
        return {"status": "stopped", "scope": scope}

    def handle_clear_stop(self, msg: dict) -> dict:
        """Restarting needs an owner approval, never just a Core message."""
        try:
            module, capability = self._scope_from(msg)
            scope = authority.node_scope(module, capability)
            authority.check_approval(msg.get("approval"), self.root_cert, kind="clear_stop",
                                     node_id=self.node_id, module=module, capability=capability,
                                     command_id=msg["id"], phash=crypto.payload_hash(self.node_id, module, capability, {}))
        except Denied as d:
            self.audit.append("clear_stop_denied", {"module": msg.get("module"), "capability": msg.get("capability"),
                                                    "reason": d.reason})
            return {"status": "denied", "reason": d.reason}
        self.db.execute("DELETE FROM stops WHERE scope=?", (scope,))
        self.audit.append("stop_cleared", {"scope": scope})
        self.sweep()
        return {"status": "cleared", "scope": scope}

    def counts(self) -> dict:
        return {"entries": self.db.execute("SELECT COUNT(*) FROM entries").fetchone()[0],
                "pulses": self.db.execute("SELECT COUNT(*) FROM pulses").fetchone()[0]}

    def status(self) -> dict:
        return {"node_id": self.node_id, "capabilities": self.sweep(), **self.counts(),
                "unsynced_audit": len(self.audit.records(unsynced_only=True)),
                "audit_chain_ok": self.audit.verify()}


# ---------- network client ----------

def client_context(node_dir: Path) -> ssl.SSLContext:
    wire.require_tls13()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=str(node_dir / "root.crt"))
    chain = node_dir / "node-chain.pem"
    chain.write_bytes((node_dir / "node.crt").read_bytes() + (node_dir / "issuer.crt").read_bytes())
    ctx.load_cert_chain(str(chain), str(node_dir / "node.key"))
    ctx.check_hostname = True
    return ctx


async def run_node(node_dir: Path | str, host: str, port: int, *, stop_event: asyncio.Event | None = None,
                   sweep_interval: float = 1.0, connect_timeout: float = 15.0, log=print) -> None:
    node_dir = Path(node_dir)
    rt = NodeRuntime(node_dir)
    ctx = client_context(node_dir)
    stop_event = stop_event or asyncio.Event()
    backoff = 0.5

    async def sweeper():
        while not stop_event.is_set():
            rt.sweep()
            await asyncio.sleep(sweep_interval)

    sweep_task = asyncio.create_task(sweeper())
    try:
        while not stop_event.is_set():
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port, ssl=ctx, server_hostname=crypto.CORE_HOSTNAME), connect_timeout)
            except (OSError, ssl.SSLError, asyncio.TimeoutError) as e:
                log(f"[{rt.node_id}] offline ({type(e).__name__}); running authorized functions locally")
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 10)
                continue
            backoff = 0.5
            rt.begin_session()
            try:
                core_cert = crypto.cert_from_der(writer.get_extra_info("ssl_object").getpeercert(binary_form=True))
                await wire.send(writer, rt.hello())
                ack = await asyncio.wait_for(wire.recv(reader), connect_timeout)  # never wait forever for Core
                if ack.get("type") != "hello_ack":
                    raise Denied(ack.get("reason", "handshake_refused"))
                rt.accept_hello_ack(ack, core_cert)
                log(f"[{rt.node_id}] connected to Seeker Core; states: {rt.sweep()}")
                while not stop_event.is_set():
                    msg = await wire.recv(reader)
                    t = msg.get("type")
                    if t == "command":
                        res = rt.handle_command(msg)
                        await wire.send(writer, {"type": "result", "id": msg["id"], **res})
                    elif t == "grant":
                        ok = rt.accept_grant(msg["token"])
                        await wire.send(writer, {"type": "ack", "id": msg.get("id"), "ok": ok})
                    elif t == "revocations":
                        rt.accept_revocations(msg["list"])
                        rt.sweep()
                        await wire.send(writer, {"type": "ack", "id": msg.get("id"), "ok": True})
                    elif t == "stop":
                        await wire.send(writer, {"type": "result", "id": msg["id"], **rt.handle_stop(msg)})
                    elif t == "clear_stop":
                        await wire.send(writer, {"type": "result", "id": msg["id"], **rt.handle_clear_stop(msg)})
                    elif t == "status":
                        await wire.send(writer, {"type": "result", "id": msg["id"], "status": "ok", "node": rt.status()})
            except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError, OSError, asyncio.TimeoutError) as e:
                log(f"[{rt.node_id}] disconnected ({type(e).__name__})")
                await asyncio.sleep(backoff)
            except Denied as d:
                log(f"[{rt.node_id}] refused session: {d.reason}")
                await asyncio.sleep(2)
            finally:
                rt.end_session()
                writer.close()
    finally:
        sweep_task.cancel()
