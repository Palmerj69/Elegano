"""Uptime adapter: feeds Uptime Kuma's view of the household into Seeker Core.

  Uptime Kuma /metrics --poll--> this adapter --observe.sock--> CorePolicy.observe()

Observe-only. The adapter talks to Core through observe.sock, which accepts nothing but
observations, so a compromised monitor can report a node as down (making it unusable)
but can never make anything available, run a command, or touch a stop or a grant.

Kuma monitor names map to Core targets through a small JSON file:

  {"source": "uptime-kuma",
   "targets": {"Robocar": {"target": "sim-node-1", "kind": "node"},
               "Ollama":  {"target": "ollama",     "kind": "service"}}}

Monitors not listed are ignored, so a new Kuma monitor never becomes a Core target by
accident.

  python -m elegana uptime run --dir ~/Elegana/data/core --map uptime-map.json \
      --kuma http://robocar.local:3001 --api-key-file ~/Elegana/data/kuma.key
"""
from __future__ import annotations

import base64
import json
import re
import socket
import time
import urllib.request
from pathlib import Path

# Uptime Kuma monitor_status values
KUMA_STATUS = {0: "down", 1: "up", 2: "pending", 3: "maintenance"}

_LINE = re.compile(r'^(monitor_status|monitor_response_time)\{(.*)\}\s+(\S+)$')
_LABEL = re.compile(r'(\w+)="((?:[^"\\]|\\.)*)"')


def parse_metrics(text: str) -> dict[str, dict]:
    """Kuma's Prometheus output -> {monitor_name: {"status": str, "response_ms": int|None}}."""
    out: dict[str, dict] = {}
    for line in text.splitlines():
        m = _LINE.match(line.strip())
        if not m:
            continue
        metric, raw, value = m.groups()
        name = dict(_LABEL.findall(raw)).get("monitor_name")
        if not name:
            continue
        try:
            v = float(value)
        except ValueError:
            continue
        entry = out.setdefault(name, {"status": None, "response_ms": None})
        if metric == "monitor_status":
            entry["status"] = KUMA_STATUS.get(int(v))
        elif v >= 0:
            entry["response_ms"] = int(round(v))
    return {k: v for k, v in out.items() if v["status"]}


def load_map(path: Path | str) -> dict:
    m = json.loads(Path(path).read_text())
    if not isinstance(m.get("targets"), dict) or not m["targets"]:
        raise ValueError("map file needs a non-empty 'targets' object")
    m.setdefault("source", "uptime-kuma")
    return m


def to_observations(parsed: dict[str, dict], mapping: dict) -> list[dict]:
    obs = []
    for name, info in sorted(parsed.items()):
        t = mapping["targets"].get(name)
        if not t:
            continue
        obs.append({"target": t["target"], "kind": t.get("kind", "service"),
                    "status": info["status"], "response_ms": info["response_ms"]})
    return obs


def fetch_metrics(kuma_url: str, api_key: str | None, timeout: float = 10.0) -> str:
    req = urllib.request.Request(kuma_url.rstrip("/") + "/metrics")
    if api_key:  # Kuma API keys: blank username, key as password
        req.add_header("Authorization", "Basic " + base64.b64encode(f":{api_key}".encode()).decode())
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode()


def send_observations(core_dir: Path | str, source: str, obs: list[dict], timeout: float = 10.0) -> dict:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(str(Path(core_dir) / "observe.sock"))
        s.sendall((json.dumps({"op": "observe", "source": source, "observations": obs}) + "\n").encode())
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    finally:
        s.close()
    return json.loads(buf)


def run(core_dir: Path | str, map_path: Path | str, kuma_url: str, api_key: str | None,
        interval: float = 30.0, log=print, once: bool = False) -> None:
    """Poll forever. Errors are logged and retried; if Kuma stays unreachable, Core's
    observations simply expire to "unknown" on their own (see OBSERVATION_TTL)."""
    mapping = load_map(map_path)
    while True:
        try:
            obs = to_observations(parse_metrics(fetch_metrics(kuma_url, api_key)), mapping)
            if obs:
                r = send_observations(core_dir, mapping["source"], obs)
                if r.get("changed"):
                    log(f"[uptime] changed: {', '.join(r['changed'])}")
                if r.get("refused"):
                    log(f"[uptime] refused: {r['refused']}")
        except Exception as e:
            log(f"[uptime] {type(e).__name__}: {e}")
        if once:
            return
        time.sleep(interval)
