# Edge cases for Core ingesting a node's audit history. Run from app/:  PYTHONPATH=. python3 tests/test_audit_ingest.py
import sqlite3
from elegana.core import CoreServer
from elegana.audit import AuditLog, GENESIS, record_hash
from elegana.authority import Denied

def chain(n, start_seq=1, prev=GENESIS, tag="a"):
    out=[]
    for s in range(start_seq, start_seq+n):
        r={"seq":s,"ts":float(s),"origin":"sim-node-1","event":f"ev{tag}{s}","data":{}, "prev":prev}
        r["hash"]=record_hash(prev,s,r["ts"],r["origin"],r["event"],r["data"]); prev=r["hash"]; out.append(r)
    return out

class P:
    def __init__(self):
        self.db=sqlite3.connect(":memory:"); self.db.execute("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT)")
        self.audit=AuditLog(self.db, origin="core")
def core():
    c=CoreServer.__new__(CoreServer); c.policy=P(); c.logs=[]; c.log=c.logs.append; return c
def events(c): return [r["event"] for r in c.policy.audit.records()]
def ing(c): return [r for r in c.policy.audit.records() if r["event"]=="node_record"]

ok=True
def check(name, cond):
    global ok; ok&=bool(cond); print(("PASS " if cond else "FAIL ")+name)

N="sim-node-1"; a=chain(10)
c=core(); check("first sync ingests all 10", c._ingest_node_audit(N,a)==10 and len(ing(c))==10)
check("lost-ack resend of same 10 + 2 new: no reset, only the 2 new ingested",
      c._ingest_node_audit(N, a+chain(2,11,a[-1]["hash"]))==12 and len(ing(c))==12 and "node_audit_reset" not in events(c))
check("node rolled back to an older copy (sends 1..10, Core holds 12): flagged, nothing stored twice",
      c._ingest_node_audit(N, a)==10 and len(ing(c))==12 and "node_audit_reset" in events(c))
cr=core(); cr._ingest_node_audit(N, a+chain(2,11,a[-1]["hash"]))
check("node restored to #10 then writes a different #11 (Core holds 1..12): only the new #11 added, flagged",
      cr._ingest_node_audit(N, chain(1,11,a[-1]["hash"],tag="z"))==11 and len(ing(cr))==13 and "node_audit_reset" in events(cr))
c2=core(); c2._ingest_node_audit(N,a)
check("wiped node (new chain 1..3): ingested and flagged",
      c2._ingest_node_audit(N,chain(3,tag="b"))==3 and len(ing(c2))==13 and "node_audit_reset" in events(c2))
check("after a reset, the next normal sync continues cleanly",
      c2._ingest_node_audit(N, chain(3,tag="b")+chain(1,4,chain(3,tag="b")[-1]["hash"],tag="b"))==4 and len(ing(c2))==14 and events(c2).count("node_audit_reset")==1)
c3=core(); c3._ingest_node_audit(N,a)
check("wiped node that ran past the old head (1..15): ingested and flagged",
      c3._ingest_node_audit(N,chain(15,tag="c"))==15 and len(ing(c3))==25 and "node_audit_reset" in events(c3))
c4=core(); c4._ingest_node_audit(N,a)
check("gap (11..13 missing): still accepted, flagged, and now written to the log",
      c4._ingest_node_audit(N,chain(3,14,"f"*64))==16 and "node_audit_gap" in events(c4) and any("gap" in l for l in c4.logs))
c5=core(); c5._ingest_node_audit(N,a)
bad=chain(2,11,a[-1]["hash"]); bad[1]["data"]={"x":1}
try: c5._ingest_node_audit(N,bad); t=False
except Denied as d: t=d.reason=="node_audit_chain_invalid"
check("tampered record still refused", t)
check("Core's own audit chain verifies in every case", all(x.policy.audit.verify() for x in (c,c2,c3,c4,c5)))
print("ALL PASS" if ok else "SOME FAILED")
