"""Seeker Core service: mutual-TLS listener for Seed Nodes plus a local admin socket,
and a separate observe socket that accepts nothing but availability observations.

Core coordinates and applies deterministic policy. It holds its own key and the
public root and issuer certificates only. It cannot sign certificates, grants,
revocation lists or owner approvals.
"""
from __future__ import annotations

import asyncio
import itertools
import json
import os
import ssl
from pathlib import Path

from . import authority, crypto, wire
from .audit import verify_chain
from .authority import Denied
from .policy import CorePolicy

FORBIDDEN_IN_CORE_DIR = ("root.key", "issuer.key", "owner.key")
MAX_OBSERVATIONS = 256


def handle_observe_request(policy: CorePolicy, req: dict) -> dict:
    """The only thing the observe socket can do. A monitor holding this socket can report
    what it saw; it cannot submit commands, import grants, set or clear stops, or read status."""
    if not isinstance(req, dict) or req.get("op") != "observe":
        raise Denied("observe_socket_accepts_only_observe")
    obs = req.get("observations")
    if not isinstance(obs, list) or not obs or len(obs) > MAX_OBSERVATIONS:
        raise Denied("malformed_observations")
    source = req.get("source")
    changed, refused = [], {}
    for o in obs:
        t = o.get("target") if isinstance(o, dict) else None
        try:
            if not isinstance(o, dict):
                raise Denied("malformed_observation")
            if policy.observe(source, t, o.get("kind", "service"), o.get("status"), o.get("response_ms")):
                changed.append(t)
        except Denied as d:
            if d.reason == "malformed_observation_source":
                raise
            refused[str(t)] = d.reason
    return {"status": "ok" if not refused else "partial", "accepted": len(obs) - len(refused),
            "changed": changed, "refused": refused}


def check_core_dir(core_dir: Path) -> None:
    for name in FORBIDDEN_IN_CORE_DIR:
        if any(core_dir.rglob(name)):
            raise SystemExit(f"refusing to start: {name} found under {core_dir}. "
                             "Root, issuer and owner keys must never be available to Seeker Core.")


def server_context(core_dir: Path) -> ssl.SSLContext:
    wire.require_tls13()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    chain = core_dir / "core-chain.pem"
    chain.write_bytes((core_dir / "core.crt").read_bytes() + (core_dir / "issuer.crt").read_bytes())
    ctx.load_cert_chain(str(chain), str(core_dir / "core.key"))
    ctx.load_verify_locations(cafile=str(core_dir / "root.crt"))
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


class RemoteExecutor:
    def __init__(self, server: "CoreServer"):
        self.server = server

    def execute(self, *, command_id, node_id, module, capability, params, grant, approval) -> dict:
        msg = {"type": "command", "id": command_id, "module": module, "capability": capability,
               "params": params, "grant": grant, "approval": approval}
        fut = asyncio.run_coroutine_threadsafe(self.server.request(node_id, msg), self.server.loop)
        res = fut.result(timeout=self.server.command_timeout)  # TimeoutError -> policy marks "uncertain"
        res = {k: v for k, v in res.items() if k not in ("type", "id", "v")}
        return res


class CoreServer:
    def __init__(self, core_dir: Path | str, host: str = "127.0.0.1", port: int = 7443,
                 command_timeout: float = 10.0, log=print):
        self.dir = Path(core_dir)
        check_core_dir(self.dir)
        self.host, self.port = host, port
        self.command_timeout = command_timeout
        self.log = log
        self.issuer_cert = crypto.load_cert(self.dir / "issuer.crt")
        self.root_cert = crypto.load_cert(self.dir / "root.crt")
        crypto.verify_issued_by(self.issuer_cert, self.root_cert)
        crypto.verify_issued_by(crypto.load_cert(self.dir / "core.crt"), self.issuer_cert)
        self.policy = CorePolicy(self.dir / "core.db", self.issuer_cert, self.root_cert, RemoteExecutor(self))
        rev = self.dir / "revocations.json"
        if self.policy.revocations() is None:
            if not rev.exists():
                raise SystemExit("no revocation list: copy the owner's revocations.json into the core directory")
            self.policy.import_revocations(json.loads(rev.read_text()))
        self.conns: dict[str, tuple[asyncio.StreamReader, asyncio.StreamWriter]] = {}
        self.pending: dict[str, asyncio.Future] = {}
        self.handlers: set[asyncio.Task] = set()
        self.ids = itertools.count(1)
        self.loop: asyncio.AbstractEventLoop | None = None

    # ---------- node connections ----------

    async def request(self, node_id: str, msg: dict) -> dict:
        if node_id not in self.conns:
            raise ConnectionError("node not connected")
        _, writer = self.conns[node_id]
        rid = msg.get("id") or f"core-{next(self.ids)}"
        msg["id"] = rid
        fut = self.loop.create_future()
        self.pending[rid] = fut
        try:
            await wire.send(writer, msg)
            return await asyncio.wait_for(fut, self.command_timeout)
        finally:
            self.pending.pop(rid, None)

    async def handle_node(self, reader, writer):
        task = asyncio.current_task()
        self.handlers.add(task)
        task.add_done_callback(self.handlers.discard)
        node_id = None
        try:
            peer = crypto.cert_from_der(writer.get_extra_info("ssl_object").getpeercert(binary_form=True))
            if crypto.cert_role(peer) != "node":
                raise Denied("peer_is_not_a_node")
            crypto.verify_issued_by(peer, self.issuer_cert)
            serial = crypto.serial_hex(peer)
            if self.policy.cert_revoked(serial):
                raise Denied("node_certificate_revoked")
            node_id = crypto.common_name(peer)
            hello = await asyncio.wait_for(wire.recv(reader), 10)
            if hello.get("type") != "hello" or hello.get("node_id") != node_id:
                raise Denied("hello_identity_mismatch")
            allowed = crypto.cert_modules(peer)
            for m in hello["manifest"]["modules"]:
                if m["id"] not in allowed:
                    raise Denied(f"module_{m['id']}_not_allowed_by_certificate")
            synced = self._ingest_node_audit(node_id, hello.get("audit", []))
            if node_id in self.conns:  # one connection per node
                self.conns[node_id][1].close()
            self.policy.set_verified(node_id, True, serial)
            for m in hello["manifest"]["modules"]:
                for c in m["capabilities"]:
                    self.policy.declare(node_id, m["id"], c["name"], c["safety"])
            await wire.send(writer, {"type": "hello_ack", "revocations": self.policy.revocations(),
                                     "stops": self.policy.stops_for(node_id),
                                     "grants": self.policy.grants_for(node_id), "audit_synced_upto": synced})
            self.conns[node_id] = (reader, writer)
            self.policy.set_available(node_id, True)
            self.log(f"[core] node {node_id} connected and verified")
            while True:
                msg = await wire.recv(reader)
                fut = self.pending.get(msg.get("id"))
                if fut and not fut.done():
                    fut.set_result(msg)
        except Denied as d:
            self.log(f"[core] refused node {node_id or '?'}: {d.reason}")
            self.policy.audit.append("node_refused", {"node": node_id, "reason": d.reason})
            try:
                await wire.send(writer, {"type": "refused", "reason": d.reason})
            except Exception:
                pass
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError, OSError, asyncio.TimeoutError):
            pass
        finally:
            if node_id and self.conns.get(node_id, (None, None))[1] is writer:
                del self.conns[node_id]
                self.policy.set_available(node_id, False)
                self.log(f"[core] node {node_id} disconnected")
            writer.close()

    def _held_node_hashes(self, node_id: str) -> dict[int, str]:
        """Node sequence number -> latest node record hash Core holds for it. Used only on the rare
        restart/rollback path, so a full scan is acceptable."""
        held = {}
        for (data,) in self.policy.audit.db.execute(
                "SELECT data FROM audit WHERE origin=? AND event='node_record' ORDER BY seq", (node_id,)):
            d = json.loads(data)
            held[d["node_seq"]] = d["node_hash"]
        return held

    def _ingest_node_audit(self, node_id: str, records: list[dict]) -> int:
        """Append the node's offline records to household history, checking the chain."""
        row = self.policy.db.execute("SELECT v FROM kv WHERE k=?", (f"audit_head:{node_id}",)).fetchone()
        head = json.loads(row[0]) if row else None
        if head and records and records[0]["seq"] <= head["seq"]:
            # The node is (re)sending records at or before the point Core already holds. That is a
            # harmless resend only if its record at Core's head is the very record Core holds.
            # Otherwise the node's history restarted (database wiped or reset) or diverged, and
            # filtering by sequence number would silently drop all of its new records.
            at_head = next((r for r in records if r["seq"] == head["seq"]), None)
            if at_head is None or at_head["hash"] != head["hash"]:
                held = self._held_node_hashes(node_id)
                fresh = [r for r in records if held.get(r["seq"]) != r["hash"]]  # skip records Core already holds
                self.policy.audit.append("node_audit_reset", {
                    "node": node_id, "previous_head_seq": head["seq"], "previous_head_hash": head["hash"],
                    "new_first_seq": records[0]["seq"], "new_first_prev": records[0]["prev"],
                    "new_last_seq": records[-1]["seq"], "already_held": len(records) - len(fresh)})
                self.log(f"[core] node {node_id} audit history restarted, rolled back or diverged "
                         f"(Core held up to #{head['seq']}; node sent #{records[0]['seq']}-#{records[-1]['seq']}, "
                         f"{len(fresh)} not already held); recorded in the audit log")
                if not fresh:  # node is behind (e.g. restored from a backup) but holds nothing new
                    return records[-1]["seq"]
                if not verify_chain(fresh, fresh[0]["prev"]):
                    self.policy.audit.append("node_audit_tampered", {"node": node_id})
                    raise Denied("node_audit_chain_invalid")
                records, head = fresh, None
        if head:
            records = [r for r in records if r["seq"] > head["seq"]]
        if not records:
            return head["seq"] if head else 0
        if head and (records[0]["seq"] != head["seq"] + 1 or records[0]["prev"] != head["hash"]):
            self.policy.audit.append("node_audit_gap", {"node": node_id, "after_seq": head["seq"],
                                                        "next_seq": records[0]["seq"]})
            self.log(f"[core] node {node_id} audit gap: Core held up to #{head['seq']}, "
                     f"node sent from #{records[0]['seq']}; recorded in the audit log")
        if not verify_chain(records, records[0]["prev"]):
            self.policy.audit.append("node_audit_tampered", {"node": node_id})
            raise Denied("node_audit_chain_invalid")
        for r in records:
            self.policy.audit.append("node_record", {"node_seq": r["seq"], "node_hash": r["hash"],
                                                     "event": r["event"], "data": r["data"], "node_ts": r["ts"]},
                                     origin=node_id)
        last = records[-1]
        self.policy.db.execute("INSERT OR REPLACE INTO kv VALUES (?,?)",
                               (f"audit_head:{node_id}", json.dumps({"seq": last["seq"], "hash": last["hash"]})))
        return last["seq"]

    # ---------- admin socket (owner's local control; protect with file permissions) ----------

    async def handle_admin(self, reader, writer):
        try:
            req = json.loads(await reader.readline())
            res = await self.admin(req)
        except Denied as d:
            res = {"status": "denied", "reason": d.reason}
        except Exception as e:
            res = {"status": "error", "reason": f"{type(e).__name__}: {e}"}
        writer.write((json.dumps(res) + "\n").encode())
        await writer.drain()
        writer.close()

    async def admin(self, req: dict) -> dict:
        op = req.get("op")
        p = self.policy
        if op == "status":
            return {"status": "ok", "core": p.status(), "connected": sorted(self.conns)}
        if op == "submit":
            return await asyncio.to_thread(p.submit, req["id"], req["node"], req["module"], req["capability"],
                                           req.get("params") or {}, req.get("approval"))
        if op == "grant":
            g = p.import_grant(req["token"])
            pushed = False
            if g["node_id"] in self.conns:
                r = await self.request(g["node_id"], {"type": "grant", "token": req["token"]})
                pushed = bool(r.get("ok"))
            return {"status": "ok", "grant_id": g["grant_id"], "pushed_to_node": pushed}
        if op == "revocations":
            r = p.import_revocations(req["list"])
            for node_id in list(self.conns):
                await self.request(node_id, {"type": "revocations", "list": req["list"]})
                ns = p.node_state(node_id)
                if ns and ns["cert_serial"] in r["certs"]:
                    self.conns[node_id][1].close()
            return {"status": "ok", "seq": r["seq"]}
        if op == "stop":
            node = req.get("node", "*")
            if "module" in req:
                module, cap = req["module"], req.get("capability", "*")
            else:
                module, cap = authority.parse_scope(req.get("scope", "*"))
            if node != "*" and p.node_state(node) is None:
                raise Denied("unknown_node")
            module, cap = authority.resolve_scope(module, cap, p.declared(None if node == "*" else node))
            p.set_stop(node, module, cap, req.get("reason", "owner stop"))
            targets = sorted(self.conns) if node == "*" else [node]
            out = {}
            for n in targets:
                if n in self.conns:
                    r = await self.request(n, {"type": "stop", "module": module, "capability": cap,
                                               "reason": req.get("reason", "")})
                    out[n] = r["status"] if r["status"] == "stopped" else f'{r["status"]}: {r.get("reason")}'
                else:
                    out[n] = "offline: stop recorded in Core and enforced there; the node is not yet stopped"
            ok = all(v == "stopped" for v in out.values())
            return {"status": "ok" if ok else "partial", "module": module, "capability": cap, "nodes": out}
        if op == "clear_stop":
            node = req["node"]
            if "module" in req:
                module, cap = req["module"], req.get("capability", "*")
            else:
                module, cap = authority.parse_scope(req.get("scope", "*"))
            if p.node_state(node) is None:
                raise Denied("unknown_node")
            module, cap = authority.resolve_scope(module, cap, p.declared(node))
            authority.check_approval(req.get("approval"), self.root_cert, kind="clear_stop", node_id=node,
                                     module=module, capability=cap, command_id=req["id"],
                                     phash=crypto.payload_hash(node, module, cap, {}))
            res = "offline"
            if node in self.conns:
                res = (await self.request(node, {"type": "clear_stop", "id": req["id"], "module": module,
                                                 "capability": cap, "approval": req["approval"]}))["status"]
                if res != "cleared":
                    return {"status": "denied", "reason": f"node refused: {res}"}
            p.clear_stop(node, module, cap)
            if module == "*":
                p.clear_stop()  # also clear a household-wide stop
            return {"status": "ok", "node_result": res}
        if op == "availability":
            return {"status": "ok", "availability": p.availability()}
        if op == "node_status":
            r = await self.request(req["node"], {"type": "status"})
            return {"status": "ok", "node": r.get("node")}
        return {"status": "error", "reason": f"unknown op {op}"}

    async def handle_observe(self, reader, writer):
        try:
            res = handle_observe_request(self.policy, json.loads(await reader.readline()))
        except Denied as d:
            res = {"status": "denied", "reason": d.reason}
        except Exception as e:
            res = {"status": "error", "reason": type(e).__name__}
        writer.write((json.dumps(res) + "\n").encode())
        await writer.drain()
        writer.close()

    # ---------- run ----------

    async def serve(self, ready: asyncio.Event | None = None, stop_event: asyncio.Event | None = None):
        self.loop = asyncio.get_running_loop()
        for n in list(p for p in self.policy.status()["nodes"]):
            self.policy.set_available(n, False)  # nothing is available until it reconnects
        tls = await asyncio.start_server(self.handle_node, self.host, self.port, ssl=server_context(self.dir))
        sock = self.dir / "admin.sock"
        if sock.exists():
            sock.unlink()
        admin = await asyncio.start_unix_server(self.handle_admin, path=str(sock))
        os.chmod(sock, 0o600)
        osock = self.dir / "observe.sock"
        if osock.exists():
            osock.unlink()
        observe = await asyncio.start_unix_server(self.handle_observe, path=str(osock))
        os.chmod(osock, 0o600)
        self.log(f"[core] Seeker Core listening on {self.host}:{self.port} (mutual TLS 1.3); "
                 f"admin socket {sock}; observe socket {osock}")
        if ready:
            ready.set()
        stop_event = stop_event or asyncio.Event()
        try:
            await stop_event.wait()
        finally:
            tls.close()
            admin.close()
            observe.close()
            for _, w in list(self.conns.values()):
                w.close()
            # Let every node handler record its disconnect before the database closes.
            if self.handlers:
                await asyncio.wait(list(self.handlers), timeout=5)
            await tls.wait_closed()
            self.policy.close()


def admin_call(core_dir: Path | str, req: dict, timeout: float = 30.0) -> dict:
    import socket
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(str(Path(core_dir) / "admin.sock"))
    s.sendall((json.dumps(req) + "\n").encode())
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    s.close()
    return json.loads(buf)
