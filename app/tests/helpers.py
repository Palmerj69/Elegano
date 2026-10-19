import asyncio
import json
import os
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

from elegana import crypto, owner
from elegana.core import CoreServer, admin_call

ROOT = Path(__file__).resolve().parents[1]
MODULES = ["sim.recorder", "sim.actuator"]


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def make_household(tmp: Path, node_ids=("sim-node-1",)) -> dict:
    od, cd = tmp / "owner", tmp / "core"
    owner.init(od)
    # Core: key generated in its own dir, cert signed by the issuer.
    cd.mkdir(mode=0o700)
    k = crypto.gen_key(); crypto.save_key(cd / "core.key", k)
    crypto.save_csr(cd / "core.csr", crypto.make_csr(k, "seeker-core"))
    owner.issue_core(od, cd / "core.csr", cd / "core.crt")
    owner.copy_public(od, cd, include_revocations=True)
    nodes = {}
    for nid in node_ids:
        nd = tmp / nid
        nd.mkdir(mode=0o700)
        nk = crypto.gen_key(); crypto.save_key(nd / "node.key", nk)
        crypto.save_csr(nd / "node.csr", crypto.make_csr(nk, nid))
        info = owner.pair_node(od, nd / "node.csr", MODULES, nd / "node.crt",
                               expected_code=crypto.pairing_code(nk.public_key()))
        owner.copy_public(od, nd)
        nodes[nid] = {"dir": nd, "serial": info["serial"]}
    return {"owner": od, "core": cd, "nodes": nodes}


class CoreThread:
    def __init__(self, core_dir: Path, port: int, command_timeout: float = 5.0):
        self.core_dir, self.port = core_dir, port
        self.command_timeout = command_timeout
        self.ready = threading.Event()
        self.loop = None
        self.stop_event = None
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        async def main():
            self.loop = asyncio.get_running_loop()
            self.stop_event = asyncio.Event()
            self.server = CoreServer(self.core_dir, "127.0.0.1", self.port,
                                     command_timeout=self.command_timeout, log=lambda *_: None)
            ready = asyncio.Event()
            task = asyncio.create_task(self.server.serve(ready, self.stop_event))
            await ready.wait()
            self.ready.set()
            await task
        asyncio.run(main())

    def start(self):
        self.thread.start()
        assert self.ready.wait(10), "core did not start"
        return self

    def stop(self):
        self.loop.call_soon_threadsafe(self.stop_event.set)
        self.thread.join(10)

    def admin(self, req):
        return admin_call(self.core_dir, req)


class NodeProcess:
    """The node really is a separate OS process."""

    def __init__(self, node_dir: Path, port: int):
        self.node_dir, self.port = node_dir, port
        self.proc = None
        self.logf = None

    def start(self):
        env = dict(os.environ, PYTHONPATH=str(ROOT))
        self.logf = open(self.node_dir / "node.log", "a")
        self.proc = subprocess.Popen([sys.executable, "-m", "elegana", "node", "run", "--dir", str(self.node_dir),
                                      "--core", f"127.0.0.1:{self.port}"], env=env, stdout=self.logf,
                                     stderr=subprocess.STDOUT, cwd=str(ROOT))
        return self

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            self.proc.wait(10)
        if self.logf:
            self.logf.close()


def wait_for(pred, timeout=15.0, interval=0.1, msg="condition"):
    end = time.time() + timeout
    while time.time() < end:
        try:
            if pred():
                return True
        except Exception:
            pass
        time.sleep(interval)
    raise AssertionError(f"timed out waiting for {msg}")


def node_db(node_dir: Path):
    return sqlite3.connect(f"file:{node_dir / 'node.db'}?mode=ro", uri=True)


def node_counts(node_dir: Path) -> dict:
    db = node_db(node_dir)
    try:
        return {"entries": db.execute("SELECT COUNT(*) FROM entries").fetchone()[0],
                "pulses": db.execute("SELECT COUNT(*) FROM pulses").fetchone()[0]}
    finally:
        db.close()


def node_cap_state(node_dir: Path, cap: str):
    db = node_db(node_dir)
    try:
        r = db.execute("SELECT state FROM cap_state WHERE cap=?", (cap,)).fetchone()
        return r[0] if r else None
    finally:
        db.close()


def connected(core: CoreThread, node_id: str) -> bool:
    return node_id in core.admin({"op": "status"})["connected"]
