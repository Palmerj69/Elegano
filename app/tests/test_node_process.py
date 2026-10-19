"""Increment 1: the simulated node runs as a separate OS process over mutual TLS 1.3.

Covers Book Two v3.1 sections 4-8 and hardware acceptance tests (chapter 21) that
apply to software: malicious Core, offline expiry, reconnect rules, stop handling,
offline audit sync, certificate revocation and unpaired devices.
"""
import json
import shutil
import tempfile
import time
import unittest
from pathlib import Path

from elegana import authority, crypto, owner
from elegana.audit import verify_chain
from elegana.core import CoreServer
from elegana.node import NodeRuntime
from tests.helpers import (CoreThread, NodeProcess, connected, free_port, make_household,
                           node_cap_state, node_counts, wait_for)

N = "sim-node-1"
REC = ("sim.recorder", "record_entry")
ACT = ("sim.actuator", "pulse")


class NodeProcessTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.h = make_household(self.tmp)
        self.od, self.cd = self.h["owner"], self.h["core"]
        self.nd = self.h["nodes"][N]["dir"]
        self.port = free_port()
        self.core = CoreThread(self.cd, self.port).start()
        self.node = NodeProcess(self.nd, self.port).start()
        wait_for(lambda: connected(self.core, N), msg="node connect")

    def tearDown(self):
        self.node.stop()
        try:
            self.core.stop()
        except Exception:
            pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def grant(self, cap=REC, tier="A1", seconds=3600):
        tok = owner.grant(self.od, N, cap[0], cap[1], tier, seconds)
        r = self.core.admin({"op": "grant", "token": tok})
        self.assertEqual(r["status"], "ok", r)
        return tok

    def send(self, cid, cap=REC, params=None, approval=None):
        return self.core.admin({"op": "submit", "id": cid, "node": N, "module": cap[0], "capability": cap[1],
                                "params": params or {}, "approval": approval})

    def restart_node(self):
        self.node.stop()
        wait_for(lambda: not connected(self.core, N), msg="node disconnect")
        self.node = NodeProcess(self.nd, self.port).start()
        wait_for(lambda: connected(self.core, N), msg="node reconnect")

    # ---------- basic behavior across processes ----------

    def test_end_to_end_confirmed_with_readback_evidence(self):
        self.grant()
        r = self.send("e2e-1", params={"text": "hello"})
        self.assertEqual(r["status"], "confirmed", r)
        self.assertEqual(r["evidence"]["readback_sha256"], crypto.sha256_hex(b"hello"))
        dup = self.send("e2e-1", params={"text": "hello"})
        self.assertTrue(dup["duplicate"])
        self.assertEqual(node_counts(self.nd)["entries"], 1)

    def test_id_reuse_with_different_contents_rejected(self):
        self.grant()
        self.send("reuse", params={"text": "a"})
        r = self.send("reuse", params={"text": "b"})
        self.assertEqual(r["status"], "rejected")
        self.assertEqual(node_counts(self.nd)["entries"], 1)

    def test_no_grant_denied_and_no_effect(self):
        r = self.send("nogrant")
        self.assertEqual(r["reason"], "no_grant")
        self.assertEqual(node_counts(self.nd)["entries"], 0)

    # ---------- Core compromise (baseline section 7) ----------

    def test_node_rejects_grant_forged_by_core(self):
        """Even if Core sends it directly, a Core-signed grant is refused by the node."""
        core_key = crypto.load_key(self.cd / "core.key")
        forged = authority.make_grant(core_key, "g-forged", N, *REC, "A1", 3600)
        loop = self.core.loop
        import asyncio
        res = asyncio.run_coroutine_threadsafe(
            self.core.server.request(N, {"type": "command", "id": "forged-1", "module": REC[0],
                                         "capability": REC[1], "params": {}, "grant": forged}), loop).result(10)
        self.assertEqual(res["status"], "denied")
        self.assertEqual(node_counts(self.nd)["entries"], 0)

    def test_core_refuses_to_start_with_issuer_key(self):
        shutil.copy(self.od / "issuer" / "issuer.key", self.cd / "issuer.key")
        with self.assertRaises(SystemExit):
            CoreServer(self.cd, port=free_port(), log=lambda *_: None)

    def test_a3_requires_owner_approval_bound_to_command(self):
        self.grant(cap=ACT, tier="A3", seconds=600)
        params = {"duration_ms": 200}
        r = self.send("pulse-1", cap=ACT, params=params)
        self.assertEqual(r["reason"], "owner_approval_required")
        appr = owner.approve(self.od, kind="execute", node_id=N, module=ACT[0], capability=ACT[1],
                             command_id="pulse-2", params=params)
        ok = self.send("pulse-2", cap=ACT, params=params, approval=appr)
        self.assertEqual(ok["status"], "confirmed", ok)
        # The same approval cannot be reused for another command or other parameters.
        bad = self.send("pulse-3", cap=ACT, params=params, approval=appr)
        self.assertEqual(bad["reason"], "approval_scope_mismatch")
        self.assertEqual(node_counts(self.nd)["pulses"], 1)

    def test_grant_tier_below_safety_floor_refused(self):
        """A safety-critical capability can't be granted at A1."""
        self.grant(cap=ACT, tier="A1", seconds=600)
        r = self.send("floor-1", cap=ACT, params={"duration_ms": 10})
        self.assertEqual(r["reason"], "grant_tier_below_safety_floor")

    # ---------- expiry, safe mode, reconnect (baseline sections 4 and 6) ----------

    def test_expiry_enters_safe_mode_and_reconnect_does_not_restore(self):
        self.grant(seconds=2)
        self.assertEqual(self.send("exp-1")["status"], "confirmed")
        wait_for(lambda: node_cap_state(self.nd, "sim.recorder.record_entry") == "safe_mode", msg="safe mode")
        self.assertEqual(self.send("exp-2")["reason"], "grant_expired")
        self.restart_node()
        self.assertEqual(node_cap_state(self.nd, "sim.recorder.record_entry"), "safe_mode")
        self.assertEqual(self.send("exp-3")["reason"], "grant_expired")
        self.grant(seconds=600)  # only a new owner grant restores authority
        self.assertEqual(self.send("exp-4")["status"], "confirmed")

    # ---------- stops ----------

    def test_stop_is_immediate_and_restart_needs_owner_approval(self):
        self.grant()
        r = self.core.admin({"op": "stop", "node": N, "scope": "sim.recorder", "reason": "test"})
        self.assertEqual(r["nodes"][N], "stopped")
        self.assertEqual(self.send("stop-1")["reason"], "safety_stop_active")
        fake = {"payload": {}, "sig": "", "signer_cert": crypto.cert_pem(crypto.load_cert(self.cd / "core.crt"))}
        bad = self.core.admin({"op": "clear_stop", "node": N, "scope": "sim.recorder", "id": "clr-1", "approval": fake})
        self.assertEqual(bad["status"], "denied")
        appr = owner.approve(self.od, kind="clear_stop", node_id=N, module="sim.recorder", capability="*",
                             command_id="clr-2")
        ok = self.core.admin({"op": "clear_stop", "node": N, "scope": "sim.recorder", "id": "clr-2", "approval": appr})
        self.assertEqual(ok["node_result"], "cleared", ok)
        self.assertEqual(self.send("stop-2")["status"], "confirmed")

    def test_stopping_one_capability_leaves_other_running(self):
        self.grant()
        self.grant(cap=ACT, tier="A3", seconds=600)
        self.core.admin({"op": "stop", "node": N, "scope": "sim.actuator/pulse"})
        params = {"duration_ms": 50}
        appr = owner.approve(self.od, kind="execute", node_id=N, module=ACT[0], capability=ACT[1],
                             command_id="ind-0", params=params)
        self.assertEqual(self.send("ind-0", cap=ACT, params=params, approval=appr)["reason"], "safety_stop_active")
        self.assertEqual(node_cap_state(self.nd, "sim.actuator.pulse"), "stopped")
        self.assertEqual(self.send("ind-1")["status"], "confirmed")

    def test_stop_whole_dotted_module_blocks_its_capability(self):
        """The regression: stopping a dotted module must really stop its capabilities."""
        self.grant(cap=ACT, tier="A3", seconds=600)
        r = self.core.admin({"op": "stop", "node": N, "scope": "sim.actuator"})
        self.assertEqual(r["status"], "ok", r)
        self.assertEqual(r["nodes"][N], "stopped")
        params = {"duration_ms": 50}
        appr = owner.approve(self.od, kind="execute", node_id=N, module=ACT[0], capability=ACT[1],
                             command_id="dot-1", params=params)
        self.assertEqual(self.send("dot-1", cap=ACT, params=params, approval=appr)["reason"], "safety_stop_active")
        self.assertEqual(node_cap_state(self.nd, "sim.actuator.pulse"), "stopped")

    def test_unknown_stop_scope_refused_by_core(self):
        for scope in ["sim.actuator.pulse", "sim", "sim.recorder/pulse", "sim.recorder "]:
            with self.subTest(scope=scope):
                r = self.core.admin({"op": "stop", "node": N, "scope": scope})
                self.assertEqual(r["status"], "denied", r)
        self.assertEqual(self.core.admin({"op": "status"})["core"]["stops"], [])

    def test_unknown_stop_scope_refused_by_node_directly(self):
        """Even if Core skipped validation, the node never acknowledges a stop that matches nothing."""
        import asyncio
        res = asyncio.run_coroutine_threadsafe(self.core.server.request(
            N, {"type": "stop", "module": "sim", "capability": "actuator"}), self.core.loop).result(10)
        self.assertEqual((res["status"], res["reason"]), ("rejected", "unknown_scope"))

    def test_stop_survives_node_restart(self):
        self.grant()
        self.core.admin({"op": "stop", "node": N, "scope": "sim.recorder/record_entry"})
        self.restart_node()
        self.assertEqual(node_cap_state(self.nd, "sim.recorder.record_entry"), "stopped")
        self.assertEqual(self.send("persist-1")["reason"], "safety_stop_active")

    # ---------- offline operation and audit sync (baseline section 2) ----------

    def test_offline_records_sync_on_reconnect(self):
        self.grant(seconds=3)
        self.core.stop()
        # Core is gone. The grant expires while the node is offline; the node records it locally.
        wait_for(lambda: node_cap_state(self.nd, "sim.recorder.record_entry") == "safe_mode", timeout=15,
                 msg="offline safe mode")
        self.core = CoreThread(self.cd, self.port).start()
        wait_for(lambda: connected(self.core, N), timeout=20, msg="reconnect after core restart")
        db = self.core.server.policy.db
        rows = db.execute("SELECT data FROM audit WHERE origin=? AND event='node_record'", (N,)).fetchall()
        events = [json.loads(r[0]) for r in rows]
        self.assertTrue(any(e["event"] == "capability_state" and e["data"]["state"] == "safe_mode" for e in events))
        self.assertTrue(self.core.server.policy.audit.verify())

    # ---------- revocation and unpaired devices ----------

    def test_revoked_node_certificate_refused(self):
        rev = owner.revoke(self.od, certs=[self.h["nodes"][N]["serial"]])
        self.core.admin({"op": "revocations", "list": rev})
        wait_for(lambda: not connected(self.core, N), msg="revoked node dropped")
        time.sleep(1.5)
        self.assertFalse(connected(self.core, N))

    def test_device_from_another_household_cannot_connect(self):
        other = make_household(self.tmp / "other", node_ids=("intruder",))
        intruder = NodeProcess(other["nodes"]["intruder"]["dir"], self.port).start()
        try:
            time.sleep(2)
            self.assertNotIn("intruder", self.core.admin({"op": "status"})["connected"])
        finally:
            intruder.stop()

    def test_node_rejects_revocation_rollback(self):
        rt_dir = self.tmp / "rt"
        shutil.copytree(self.nd, rt_dir, ignore=shutil.ignore_patterns("node.db*", "node.log"))
        rt = NodeRuntime(rt_dir)
        new = owner.revoke(self.od, grants=["g-x"])
        rt.accept_revocations(new)
        old = json.loads((self.cd / "revocations.json").read_text())  # seq 0
        with self.assertRaises(authority.Denied):
            rt.accept_revocations(old)

    def test_node_audit_chain_verifies(self):
        self.grant()
        self.send("aud-1")
        rt_records = []
        import sqlite3
        db = sqlite3.connect(self.nd / "node.db")
        for s, t, o, e, d, p, h in db.execute("SELECT seq,ts,origin,event,data,prev,hash FROM audit ORDER BY seq"):
            rt_records.append({"seq": s, "ts": t, "origin": o, "event": e, "data": json.loads(d), "prev": p, "hash": h})
        db.close()
        self.assertTrue(verify_chain(rt_records))


if __name__ == "__main__":
    unittest.main()
