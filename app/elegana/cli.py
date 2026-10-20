"""Command line: python -m elegana {owner,core,node} ..."""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from . import authority, crypto, owner


def _print(obj):
    print(json.dumps(obj, indent=2))


def _init_identity(dir_: Path, name: str, keyname: str) -> None:
    dir_.mkdir(parents=True, exist_ok=True, mode=0o700)
    if (dir_ / f"{keyname}.key").exists():
        raise SystemExit(f"{dir_} already has a key")
    key = crypto.gen_key()  # generated here; the private key never leaves this directory
    crypto.save_key(dir_ / f"{keyname}.key", key)
    crypto.save_csr(dir_ / f"{keyname}.csr", crypto.make_csr(key, name))
    print(f"Created {dir_ / (keyname + '.csr')}")
    print(f"Pairing code for {name}: {crypto.pairing_code(key.public_key())}")


def _tlog(msg: str) -> None:
    """Service log line with a local timestamp, flushed immediately."""
    import datetime
    print(f"{datetime.datetime.now().astimezone().isoformat(timespec='seconds')} {msg}", flush=True)


def _run_service(make_coro) -> None:
    """Run until SIGTERM or SIGINT, then shut down cleanly (launchd sends SIGTERM on stop)."""
    import signal

    async def runner():
        task = asyncio.current_task()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                loop.add_signal_handler(sig, task.cancel)
            except (NotImplementedError, RuntimeError):
                pass
        try:
            await make_coro()
        except asyncio.CancelledError:
            pass

    try:
        asyncio.run(runner())
    except KeyboardInterrupt:
        pass


def main(argv=None):
    ap = argparse.ArgumentParser(prog="elegana")
    sub = ap.add_subparsers(dest="role", required=True)

    # ----- owner -----
    o = sub.add_parser("owner", help="root of trust, issuer, grants and approvals (keep off the hub)")
    osub = o.add_subparsers(dest="cmd", required=True)
    x = osub.add_parser("init"); x.add_argument("--dir", required=True)
    x = osub.add_parser("issue-core"); x.add_argument("--dir", required=True); x.add_argument("--csr", required=True); x.add_argument("--out", required=True)
    x = osub.add_parser("pair-node"); x.add_argument("--dir", required=True); x.add_argument("--csr", required=True)
    x.add_argument("--modules", required=True, help="comma-separated modules the node may host")
    x.add_argument("--out", required=True); x.add_argument("--code", help="code the node displayed (skips the prompt)")
    x = osub.add_parser("grant"); x.add_argument("--dir", required=True); x.add_argument("--node", required=True)
    x.add_argument("--module", required=True); x.add_argument("--capability", required=True)
    x.add_argument("--tier", required=True, choices=["A0", "A1", "A2", "A3"]); x.add_argument("--seconds", type=int, required=True)
    x.add_argument("--out")
    x = osub.add_parser("approve"); x.add_argument("--dir", required=True); x.add_argument("--node", required=True)
    x.add_argument("--kind", default="execute", choices=["execute", "clear_stop"])
    x.add_argument("--module", default="*"); x.add_argument("--capability", default="*")
    x.add_argument("--id", required=True, help="command ID (or clear-stop request ID)")
    x.add_argument("--params", default="{}"); x.add_argument("--seconds", type=int, default=120); x.add_argument("--out")
    x = osub.add_parser("revoke"); x.add_argument("--dir", required=True)
    x.add_argument("--grant", action="append", default=[]); x.add_argument("--cert", action="append", default=[])

    # ----- core -----
    c = sub.add_parser("core", help="Seeker Core service and its local admin commands")
    csub = c.add_subparsers(dest="cmd", required=True)
    x = csub.add_parser("init"); x.add_argument("--dir", required=True)
    x = csub.add_parser("run"); x.add_argument("--dir", required=True); x.add_argument("--host", default="127.0.0.1"); x.add_argument("--port", type=int, default=7443)
    x = csub.add_parser("status"); x.add_argument("--dir", required=True)
    x = csub.add_parser("availability"); x.add_argument("--dir", required=True)
    x = csub.add_parser("node-status"); x.add_argument("--dir", required=True); x.add_argument("--node", required=True)
    x = csub.add_parser("send"); x.add_argument("--dir", required=True); x.add_argument("--id", required=True)
    x.add_argument("--node", required=True); x.add_argument("--module", required=True); x.add_argument("--capability", required=True)
    x.add_argument("--params", default="{}"); x.add_argument("--approval")
    x = csub.add_parser("grant"); x.add_argument("--dir", required=True); x.add_argument("token")
    x = csub.add_parser("revocations"); x.add_argument("--dir", required=True); x.add_argument("list")
    x = csub.add_parser("stop"); x.add_argument("--dir", required=True); x.add_argument("--node", default="*"); x.add_argument("--scope", default="*"); x.add_argument("--reason", default="owner stop")
    x = csub.add_parser("clear-stop"); x.add_argument("--dir", required=True); x.add_argument("--node", required=True)
    x.add_argument("--scope", default="*"); x.add_argument("--id", required=True); x.add_argument("--approval", required=True)

    # ----- node -----
    n = sub.add_parser("node", help="simulated Seed Node process")
    nsub = n.add_subparsers(dest="cmd", required=True)
    x = nsub.add_parser("init"); x.add_argument("--dir", required=True); x.add_argument("--id", required=True)
    x = nsub.add_parser("run"); x.add_argument("--dir", required=True); x.add_argument("--core", default="127.0.0.1:7443")
    x = nsub.add_parser("status"); x.add_argument("--dir", required=True)

    # ----- uptime (observe-only availability feed from Uptime Kuma) -----
    u = sub.add_parser("uptime", help="feed Uptime Kuma availability into Core (observe-only)")
    usub = u.add_subparsers(dest="cmd", required=True)
    x = usub.add_parser("run"); x.add_argument("--dir", required=True, help="Core directory (holds observe.sock)")
    x.add_argument("--map", required=True, help="JSON mapping Kuma monitor names to Core targets")
    x.add_argument("--kuma", required=True, help="Uptime Kuma base URL, e.g. http://robocar.local:3001")
    x.add_argument("--api-key-file", help="file holding the Kuma API key (kept out of argv and logs)")
    x.add_argument("--interval", type=float, default=30.0); x.add_argument("--once", action="store_true")

    a = ap.parse_args(argv)
    try:
        _dispatch(a)
    except authority.Denied as d:
        raise SystemExit(f"refused: {d.reason}")


def _dispatch(a):

    if a.role == "owner":
        if a.cmd == "init":
            r = owner.init(a.dir)
            print(f"Initialized. Public files for Core and nodes: {r['public']}")
            print(f"IMPORTANT: move {r['root']}/root.key to offline storage. It is only needed to replace the issuer or owner key.")
        elif a.cmd == "issue-core":
            print("Seeker Core certificate serial:", owner.issue_core(a.dir, a.csr, a.out))
        elif a.cmd == "pair-node":
            def confirm(node_id, code):
                ans = input(f"Node '{node_id}' pairing code is {code}. Does it match the code on the node? [y/N] ")
                return ans.strip().lower() == "y"
            _print(owner.pair_node(a.dir, a.csr, authority.parse_module_list(a.modules), a.out,
                                   expected_code=a.code, confirm=confirm))
        elif a.cmd == "grant":
            tok = owner.grant(a.dir, a.node, a.module, a.capability, a.tier, a.seconds)
            (Path(a.out).write_text(json.dumps(tok)) if a.out else _print(tok))
        elif a.cmd == "approve":
            ap_ = owner.approve(a.dir, kind=a.kind, node_id=a.node, module=a.module, capability=a.capability,
                                command_id=a.id, params=json.loads(a.params), seconds=a.seconds)
            (Path(a.out).write_text(json.dumps(ap_)) if a.out else _print(ap_))
        elif a.cmd == "revoke":
            r = owner.revoke(a.dir, a.grant, a.cert)
            print(f"Revocation list seq {r['payload']['seq']} written to {Path(a.dir) / 'public' / 'revocations.json'}")
        return

    if a.role == "core":
        from .core import CoreServer, admin_call
        d = Path(a.dir)
        if a.cmd == "init":
            _init_identity(d, "seeker-core", "core")
            return
        if a.cmd == "run":
            srv = CoreServer(d, a.host, a.port, log=_tlog)
            _tlog("[core] starting")
            _run_service(srv.serve)
            _tlog("[core] stopped")
            return
        if a.cmd == "status":
            _print(admin_call(d, {"op": "status"}))
        elif a.cmd == "availability":
            _print(admin_call(d, {"op": "availability"}))
        elif a.cmd == "node-status":
            _print(admin_call(d, {"op": "node_status", "node": a.node}))
        elif a.cmd == "send":
            approval = json.loads(Path(a.approval).read_text()) if a.approval else None
            _print(admin_call(d, {"op": "submit", "id": a.id, "node": a.node, "module": a.module,
                                  "capability": a.capability, "params": json.loads(a.params), "approval": approval}))
        elif a.cmd == "grant":
            _print(admin_call(d, {"op": "grant", "token": json.loads(Path(a.token).read_text())}))
        elif a.cmd == "revocations":
            _print(admin_call(d, {"op": "revocations", "list": json.loads(Path(a.list).read_text())}))
        elif a.cmd == "stop":
            _print(admin_call(d, {"op": "stop", "node": a.node, "scope": a.scope, "reason": a.reason}))
        elif a.cmd == "clear-stop":
            _print(admin_call(d, {"op": "clear_stop", "node": a.node, "scope": a.scope, "id": a.id,
                                  "approval": json.loads(Path(a.approval).read_text())}))
        return

    if a.role == "uptime":
        from . import uptime
        key = Path(a.api_key_file).read_text().strip() if a.api_key_file else None
        _tlog(f"[uptime] feeding {a.kuma} into {a.dir}")
        uptime.run(a.dir, a.map, a.kuma, key, a.interval, log=_tlog, once=a.once)
        return

    if a.role == "node":
        d = Path(a.dir)
        if a.cmd == "init":
            _init_identity(d, a.id, "node")
            return
        if a.cmd == "run":
            from .node import run_node
            host, port = a.core.rsplit(":", 1)
            _tlog(f"[node] starting from {d}")
            _run_service(lambda: run_node(d, host, int(port), log=_tlog))
            _tlog(f"[node] stopped ({d})")
            return
        if a.cmd == "status":
            from .node import NodeRuntime
            _print(NodeRuntime(d).status())


if __name__ == "__main__":
    sys.exit(main())
