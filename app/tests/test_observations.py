# Availability observations (Uptime Kuma feed). Run from app/:  PYTHONPATH=. python3 tests/test_observations.py
#
# The rule under test: observations are advisory and subtract-only. A fresh "down" makes a
# target unusable; nothing an observation says can make anything usable; stale data expires
# to "unknown"; the observe socket can do nothing but observe.
import tempfile
from pathlib import Path

from elegana import policy as pol
from elegana.authority import Denied
from elegana.core import handle_observe_request
from elegana.policy import CorePolicy
from elegana import uptime

ok = True
def check(name, cond):
    global ok; ok &= bool(cond); print(("PASS " if cond else "FAIL ") + name)

def denied(fn, reason):
    try: fn(); return False
    except Denied as d: return d.reason == reason

def fresh():
    d = tempfile.mkdtemp()
    return CorePolicy(Path(d) / "core.db", issuer_cert=None, root_cert=None)

T0 = 1_000_000.0
N = "sim-node-1"

# --- recording and auditing ---
p = fresh()
check("first observation is a change", p.observe("uptime-kuma", "ollama", "service", "up", 12, at=T0))
check("same status again is not a change", not p.observe("uptime-kuma", "ollama", "service", "up", 15, at=T0 + 30))
check("up -> down is a change", p.observe("uptime-kuma", "ollama", "service", "down", None, at=T0 + 60))
ev = [r for r in p.audit.records() if r["event"] == "observed"]
check("only changes are audited (2 records, not 3)", len(ev) == 2)
check("audit records what it was before", ev[-1]["data"]["was"] == "up" and ev[-1]["data"]["status"] == "down")
check("audit chain verifies", p.audit.verify())

# --- validation ---
check("bad source refused", denied(lambda: p.observe("Uptime Kuma!", "x", "service", "up"), "malformed_observation_source"))
check("bad target refused", denied(lambda: p.observe("uptime-kuma", "../etc", "service", "up"), "malformed_observation_target"))
check("unknown kind refused", denied(lambda: p.observe("uptime-kuma", "x", "robot", "up"), "unknown_observation_kind"))
check("unknown status refused", denied(lambda: p.observe("uptime-kuma", "x", "service", "fine"), "unknown_observation_status"))
p.observe("uptime-kuma", "shim", "service", "up", -5, at=T0)
check("negative response time stored as unknown", p.availability(at=T0)["shim"]["response_ms"] is None)

# --- expiry ---
p = fresh()
p.observe("uptime-kuma", "ollama", "service", "up", 10, at=T0)
check("fresh observation reads back", p.observation("ollama", at=T0 + 10) == "up")
check("expired observation reads 'unknown'", p.observation("ollama", at=T0 + pol.OBSERVATION_TTL + 1) == "unknown")
check("never-seen target reads 'unknown'", p.observation("nothing", at=T0) == "unknown")
check("a service is usable only while freshly observed up",
      p.availability(at=T0)["ollama"]["usable"] and not p.availability(at=T0 + pol.OBSERVATION_TTL + 1)["ollama"]["usable"])
p.observe("uptime-kuma", "ollama", "service", "up", 10, at=T0 + 1000)
check("after expiry, the same status counts as a change again (monitor came back)",
      [r["data"]["was"] for r in p.audit.records() if r["event"] == "observed"][-1] == "unknown")

# --- subtract-only for nodes ---
p = fresh()
p.set_verified(N, True, "abc")
p.set_available(N, True)
check("connected node with no observation is usable", p.availability(at=T0)[N]["usable"])
p.observe("uptime-kuma", N, "node", "down", at=T0)
check("connected node observed down is NOT usable", not p.availability(at=T0)[N]["usable"])
p.observe("uptime-kuma", N, "node", "maintenance", at=T0 + 1)
check("maintenance also counts as unusable", not p.availability(at=T0 + 1)[N]["usable"])
p.observe("uptime-kuma", N, "node", "down", at=T0)
check("down observation expires and the node is usable again",
      p.availability(at=T0 + pol.OBSERVATION_TTL + 1)[N]["usable"])

p = fresh()
p.set_verified(N, True, "abc")
p.set_available(N, False)
p.observe("uptime-kuma", N, "node", "up", at=T0)
check("disconnected node observed UP is still not usable (an observation never grants)",
      not p.availability(at=T0)[N]["usable"])
p.set_available(N, True); p.set_verified(N, False)
check("unverified node observed up is not usable", not p.availability(at=T0)[N]["usable"])

# --- the command path ---
p = fresh()
p.declare(N, "sim.recorder", "record_entry", "none")
p.set_verified(N, True, None)
p.set_available(N, True)
p.observe("uptime-kuma", N, "node", "down")
r = p.submit("c-obs-1", N, "sim.recorder", "record_entry", {"text": "hi"})
check("command to a node observed down is denied with node_observed_down",
      r["status"] == "denied" and r["reason"] == "node_observed_down")
p2 = fresh()
p2.declare(N, "sim.recorder", "record_entry", "none")
p2.set_verified(N, True, None)
p2.set_available(N, True)
p2.observe("uptime-kuma", N, "node", "up")
r = p2.submit("c-obs-2", N, "sim.recorder", "record_entry", {"text": "hi"})
check("an 'up' observation does not stand in for a grant", r["status"] == "denied" and r["reason"] == "no_grant")

# --- the observe socket handler ---
p = fresh()
check("observe socket refuses any other op",
      denied(lambda: handle_observe_request(p, {"op": "submit", "id": "x"}), "observe_socket_accepts_only_observe"))
check("observe socket refuses stop",
      denied(lambda: handle_observe_request(p, {"op": "stop", "node": "*"}), "observe_socket_accepts_only_observe"))
check("empty batch refused",
      denied(lambda: handle_observe_request(p, {"op": "observe", "source": "uptime-kuma", "observations": []}), "malformed_observations"))
check("oversized batch refused",
      denied(lambda: handle_observe_request(p, {"op": "observe", "source": "uptime-kuma",
             "observations": [{"target": "t", "status": "up"}] * 257}), "malformed_observations"))
check("bad source refuses the whole batch",
      denied(lambda: handle_observe_request(p, {"op": "observe", "source": "", "observations": [{"target": "a", "status": "up"}]}),
             "malformed_observation_source"))
r = handle_observe_request(p, {"op": "observe", "source": "uptime-kuma", "observations": [
    {"target": "ollama", "kind": "service", "status": "up", "response_ms": 9},
    {"target": "BAD NAME", "status": "up"},
    "not-a-dict"]})
check("mixed batch: good ones kept, bad ones listed", r["status"] == "partial" and r["accepted"] == 1
      and r["changed"] == ["ollama"] and set(r["refused"]) == {"BAD NAME", "None"})

# --- the Kuma adapter ---
METRICS = '''# HELP monitor_status Monitor Status (1 = UP, 0= DOWN, 2= PENDING, 3= MAINTENANCE)
monitor_status{monitor_name="Robocar",monitor_type="ping",monitor_url="https://",monitor_hostname="robocar.local",monitor_port="null"} 1
monitor_response_time{monitor_name="Robocar",monitor_type="ping",monitor_url="https://",monitor_hostname="robocar.local",monitor_port="null"} 4.6
monitor_status{monitor_name="Ollama",monitor_type="http",monitor_url="http://mac-mini.local:11434/api/tags",monitor_hostname="null",monitor_port="null"} 0
monitor_response_time{monitor_name="Ollama",monitor_type="http",monitor_url="http://mac-mini.local:11434/api/tags",monitor_hostname="null",monitor_port="null"} -1
monitor_status{monitor_name="Unmapped",monitor_type="ping",monitor_url="https://",monitor_hostname="x",monitor_port="null"} 1
'''
parsed = uptime.parse_metrics(METRICS)
check("adapter parses status and response time",
      parsed["Robocar"] == {"status": "up", "response_ms": 5} and parsed["Ollama"] == {"status": "down", "response_ms": None})
mapping = {"source": "uptime-kuma", "targets": {"Robocar": {"target": N, "kind": "node"},
                                                 "Ollama": {"target": "ollama", "kind": "service"}}}
obs = uptime.to_observations(parsed, mapping)
check("unmapped Kuma monitors are ignored", [o["target"] for o in obs] == ["ollama", N])
p = fresh()
r = handle_observe_request(p, {"op": "observe", "source": "uptime-kuma", "observations": obs})
check("adapter output is accepted end to end", r["status"] == "ok" and r["accepted"] == 2)
check("Ollama shows unusable to the Router", not p.availability()["ollama"]["usable"])

print("ALL PASS" if ok else "SOME FAILED")
raise SystemExit(0 if ok else 1)
