"""The eight Prototype 0.1 policy scenarios (Design Book validation checklist), rebuilt on
Book Two v3.1 authority: grants are issuer-signed tokens Core can check but not create."""
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path

from elegana import crypto, owner
from elegana.policy import CorePolicy
from tests.helpers import make_household


class SimExecutor:
    """In-process simulated node: records a test entry and confirms it by reading it back."""

    def __init__(self, path):
        self.db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self.db.execute("CREATE TABLE IF NOT EXISTS effects (id INTEGER PRIMARY KEY, command_id TEXT, capability TEXT)")
        self.lock = threading.Lock()

    def execute(self, *, command_id, node_id, module, capability, params, grant, approval):
        with self.lock:
            time.sleep(0.02)  # widen the race window for the concurrency test
            cur = self.db.execute("INSERT INTO effects(command_id, capability) VALUES (?,?)", (command_id, capability))
            back = self.db.execute("SELECT id FROM effects WHERE id=?", (cur.lastrowid,)).fetchone()
        return {"status": "confirmed", "evidence": {"effect_id": back[0]}}

    def count(self, command_id=None):
        q, a = "SELECT COUNT(*) FROM effects", ()
        if command_id:
            q, a = q + " WHERE command_id=?", (command_id,)
        return self.db.execute(q, a).fetchone()[0]


N = "sim-node-1"


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.h = make_household(self.tmp)
        self.od = self.h["owner"]
        self.issuer = crypto.load_cert(self.h["core"] / "issuer.crt")
        self.root = crypto.load_cert(self.h["core"] / "root.crt")
        self.ex = SimExecutor(self.tmp / "effects.db")
        self.p = self._policy()

    def _policy(self):
        p = CorePolicy(self.tmp / "core.db", self.issuer, self.root, self.ex)
        if p.revocations() is None:
            import json
            p.import_revocations(json.loads((self.h["core"] / "revocations.json").read_text()))
        return p

    def ready(self, cap="record_entry", module="sim.recorder", tier="A1", grant=True):
        self.p.declare(N, module, cap, "none")
        self.p.set_verified(N, True, self.h["nodes"][N]["serial"])
        self.p.set_available(N, True)
        if grant:
            return self.p.import_grant(owner.grant(self.od, N, module, cap, tier, 3600))

    # 1
    def test_repeat_command_one_effect(self):
        self.ready()
        a = self.p.submit("c1", N, "sim.recorder", "record_entry", {"text": "hi"})
        b = self.p.submit("c1", N, "sim.recorder", "record_entry", {"text": "hi"})
        self.assertEqual(a["status"], "confirmed")
        self.assertTrue(b["duplicate"])
        self.assertEqual(a["evidence"], b["evidence"])
        self.assertEqual(self.ex.count("c1"), 1)

    # 2
    def test_concurrent_duplicates_one_effect(self):
        self.ready()
        results = []
        ts = [threading.Thread(target=lambda: results.append(
            self.p.submit("c2", N, "sim.recorder", "record_entry", {"text": "x"}))) for _ in range(4)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(len(results), 4)
        self.assertTrue(all(r["status"] == "confirmed" for r in results))
        self.assertEqual(self.ex.count("c2"), 1)

    # 3
    def test_changed_payload_same_id_rejected(self):
        self.ready()
        self.p.submit("c3", N, "sim.recorder", "record_entry", {"text": "a"})
        r = self.p.submit("c3", N, "sim.recorder", "record_entry", {"text": "b"})
        self.assertEqual(r["status"], "rejected")
        self.assertEqual(self.ex.count("c3"), 1)

    # 4
    def test_revoke_while_unavailable_then_reconnect(self):
        g = self.ready()
        self.p.set_available(N, False)
        old = self.p.submit("c4-old", N, "sim.recorder", "record_entry", {})
        self.assertEqual(old["reason"], "node_unavailable")
        self.p.import_revocations(owner.revoke(self.od, grants=[g["grant_id"]]))
        self.p.set_available(N, True)
        new = self.p.submit("c4-new", N, "sim.recorder", "record_entry", {})
        self.assertEqual((new["status"], new["reason"]), ("denied", "grant_revoked"))
        again = self.p.submit("c4-old", N, "sim.recorder", "record_entry", {})
        self.assertEqual(again["status"], "denied")  # stored denial, not retried
        self.assertEqual(self.ex.count(), 0)

    # 5
    def test_stop_persists_across_restart(self):
        self.ready()
        self.p.set_stop(N)
        self.p.close()
        self.p = self._policy()
        r = self.p.submit("c5", N, "sim.recorder", "record_entry", {})
        self.assertEqual(r["reason"], "safety_stop_active")
        self.assertEqual(self.ex.count(), 0)

    # 6
    def test_added_capability_no_inherited_permission(self):
        self.ready()
        self.p.declare(N, "sim.recorder", "erase_all", "none")
        r = self.p.submit("c6", N, "sim.recorder", "erase_all", {})
        self.assertEqual(r["reason"], "no_grant")

    # 7
    def test_available_but_unverified_denied(self):
        self.p.declare(N, "sim.recorder", "record_entry", "none")
        self.p.set_available(N, True)
        self.p.import_grant(owner.grant(self.od, N, "sim.recorder", "record_entry", "A1", 3600))
        r = self.p.submit("c7", N, "sim.recorder", "record_entry", {})
        self.assertEqual(r["reason"], "node_not_verified")

    # 8
    def test_stop_one_capability_other_continues(self):
        self.ready()
        self.ready(cap="record_note")
        self.p.set_stop(N, "sim.recorder", "record_entry")
        a = self.p.submit("c8a", N, "sim.recorder", "record_entry", {})
        b = self.p.submit("c8b", N, "sim.recorder", "record_note", {})
        self.assertEqual(a["reason"], "safety_stop_active")
        self.assertEqual(b["status"], "confirmed")

    # extra: Core cannot forge a grant
    def test_core_cannot_forge_grant(self):
        self.ready(grant=False)
        core_key = crypto.load_key(self.h["core"] / "core.key")
        from elegana import authority
        forged = authority.make_grant(core_key, "g-forged", N, "sim.recorder", "record_entry", "A1", 3600)
        with self.assertRaises(ValueError):
            self.p.import_grant(forged)

    def test_audit_chain_tamper_detected(self):
        self.ready()
        self.p.submit("c9", N, "sim.recorder", "record_entry", {})
        self.assertTrue(self.p.audit.verify())
        self.p.db.execute("UPDATE audit SET data='{}' WHERE seq=2")
        self.assertFalse(self.p.audit.verify())


if __name__ == "__main__":
    unittest.main()
