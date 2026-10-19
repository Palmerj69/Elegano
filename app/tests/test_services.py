"""Service behavior: Core and nodes run under launchd, which stops them with SIGTERM
and restarts them after a crash. Both must shut down cleanly and recover."""
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from elegana.core import admin_call
from tests.helpers import ROOT, NodeProcess, free_port, make_household, wait_for

N = "sim-node-1"


def start_core(core_dir: Path, port: int, log: Path) -> subprocess.Popen:
    env = dict(os.environ, PYTHONPATH=str(ROOT), PYTHONUNBUFFERED="1")
    return subprocess.Popen([sys.executable, "-m", "elegana", "core", "run", "--dir", str(core_dir),
                             "--port", str(port)], env=env, cwd=str(ROOT),
                            stdout=open(log, "a"), stderr=subprocess.STDOUT)


def connected(core_dir: Path) -> list:
    try:
        return admin_call(core_dir, {"op": "status"}, timeout=2)["connected"]
    except Exception:
        return []


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.h = make_household(self.tmp)
        self.cd, self.nd = self.h["core"], self.h["nodes"][N]["dir"]
        self.port = free_port()
        self.log = self.tmp / "core.log"
        self.core = start_core(self.cd, self.port, self.log)
        self.node = NodeProcess(self.nd, self.port).start()
        wait_for(lambda: N in connected(self.cd), timeout=20, msg="node connect")

    def tearDown(self):
        self.node.stop()
        if self.core.poll() is None:
            self.core.kill()
            self.core.wait(10)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_core_sigterm_is_clean(self):
        self.core.send_signal(signal.SIGTERM)
        self.assertEqual(self.core.wait(15), 0)
        text = self.log.read_text()
        self.assertIn("[core] stopped", text)
        self.assertNotIn("Traceback", text)
        self.assertNotIn("closed database", text)

    def test_node_sigterm_is_clean(self):
        self.node.proc.send_signal(signal.SIGTERM)
        self.assertEqual(self.node.proc.wait(15), 0)
        self.assertNotIn("Traceback", (self.nd / "node.log").read_text())

    def test_core_crash_and_restart_node_reconnects(self):
        """What launchd does after a crash: Core is killed hard and started again."""
        self.core.kill()
        self.core.wait(10)
        wait_for(lambda: self.node.proc.poll() is None, msg="node survives core crash")
        self.core = start_core(self.cd, self.port, self.log)
        wait_for(lambda: N in connected(self.cd), timeout=30, msg="node reconnects after core restart")
        st = admin_call(self.cd, {"op": "status"})
        self.assertTrue(st["core"]["audit_chain_ok"])

    def test_node_crash_and_restart_reconnects(self):
        self.node.proc.kill()
        self.node.proc.wait(10)
        wait_for(lambda: N not in connected(self.cd), msg="core notices node gone")
        self.node = NodeProcess(self.nd, self.port).start()
        wait_for(lambda: N in connected(self.cd), timeout=20, msg="node reconnects after restart")


if __name__ == "__main__":
    unittest.main()


class StalledCoreTests(unittest.TestCase):
    def test_node_retries_when_core_accepts_but_never_answers(self):
        """After a reboot under heavy load, Core may accept a connection and stall.
        The node must time out and retry, not wait forever."""
        import asyncio
        from elegana.node import run_node
        tmp = Path(tempfile.mkdtemp())
        try:
            h = make_household(tmp)
            nd = h["nodes"][N]["dir"]
            lines = []

            async def main():
                async def stall(reader, writer):
                    await asyncio.sleep(30)
                srv = await asyncio.start_server(stall, "127.0.0.1", 0)
                port = srv.sockets[0].getsockname()[1]
                stop = asyncio.Event()
                task = asyncio.create_task(run_node(nd, "127.0.0.1", port, stop_event=stop,
                                                    connect_timeout=0.5, log=lines.append))
                await asyncio.sleep(3)
                task.cancel()
                srv.close()
                try:
                    await task
                except asyncio.CancelledError:
                    pass

            asyncio.run(main())
            retries = [l for l in lines if "TimeoutError" in l]
            self.assertGreaterEqual(len(retries), 2, lines)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
