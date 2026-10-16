"""Owner tools: Seeker Root of Trust, issuer, owner approval key, grants, approvals, revocations.

Directory layout (keep this OFF the hub that runs Seeker Core):

  owner/root/root.key        offline root signing key. Move to a hardware key or offline media after init.
  owner/root/root.crt
  owner/issuer/issuer.key    separately protected issuer (Book Two H1). Signs Seeker Certificates,
  owner/issuer/issuer.crt    grants and revocation lists. Core never has this key.
  owner/issuer/state.json    revocation sequence and lists
  owner/approver/owner.key   owner approval key, certified by the root, for A3 approvals and clearing stops
  owner/approver/owner.crt
  owner/public/              root.crt, issuer.crt, revocations.json — the only files Core and nodes receive
"""
from __future__ import annotations

import json
import secrets
import shutil
from pathlib import Path

from . import authority, crypto


def init(owner_dir: Path | str) -> dict:
    d = Path(owner_dir)
    if (d / "root" / "root.key").exists():
        raise SystemExit(f"{d} already initialized")
    root_key = crypto.gen_key()
    root_cert = crypto.make_root(root_key)
    crypto.save_key(d / "root" / "root.key", root_key)
    crypto.save_cert(d / "root" / "root.crt", root_cert)

    issuer_key = crypto.gen_key()
    issuer_cert = crypto.make_issuer(issuer_key.public_key(), root_key, root_cert)
    crypto.save_key(d / "issuer" / "issuer.key", issuer_key)
    crypto.save_cert(d / "issuer" / "issuer.crt", issuer_cert)

    owner_key = crypto.gen_key()
    owner_cert = crypto.issue_leaf(root_key, root_cert, owner_key.public_key(), "household-owner", "owner", days=365)
    crypto.save_key(d / "approver" / "owner.key", owner_key)
    crypto.save_cert(d / "approver" / "owner.crt", owner_cert)

    pub = d / "public"
    pub.mkdir(parents=True, exist_ok=True)
    crypto.save_cert(pub / "root.crt", root_cert)
    crypto.save_cert(pub / "issuer.crt", issuer_cert)
    state = {"seq": 0, "grants": [], "certs": []}
    (d / "issuer" / "state.json").write_text(json.dumps(state))
    rev = authority.make_revocations(issuer_key, 0, [], [])
    (pub / "revocations.json").write_text(json.dumps(rev, indent=1))
    return {"root": str(d / "root"), "public": str(pub)}


def _issuer(d: Path):
    return crypto.load_key(d / "issuer" / "issuer.key"), crypto.load_cert(d / "issuer" / "issuer.crt")


def issue_core(owner_dir, csr_path, out_path) -> str:
    d = Path(owner_dir)
    key, cert = _issuer(d)
    csr = crypto.load_csr(csr_path)
    leaf = crypto.issue_leaf(key, cert, csr.public_key(), "seeker-core", "core")
    crypto.save_cert(Path(out_path), leaf)
    return crypto.serial_hex(leaf)


def pair_node(owner_dir, csr_path, modules: list[str], out_path, expected_code: str | None = None,
              confirm=None) -> dict:
    """Pairing: the code shown here must match the code the node displayed (stops a rogue device)."""
    d = Path(owner_dir)
    modules = [authority.check_module_name(m.strip()) for m in modules]
    if not modules:
        raise authority.Denied("no_modules")
    key, cert = _issuer(d)
    csr = crypto.load_csr(csr_path)
    node_id = crypto.common_name(csr)
    code = crypto.pairing_code(csr.public_key())
    if expected_code is not None:
        if expected_code.replace("-", "") != code.replace("-", ""):
            raise SystemExit(f"pairing code mismatch: node shows {expected_code}, request has {code}. Not signed.")
    elif confirm is not None and not confirm(node_id, code):
        raise SystemExit("pairing not confirmed. Not signed.")
    leaf = crypto.issue_leaf(key, cert, csr.public_key(), node_id, "node", modules=modules)
    crypto.save_cert(Path(out_path), leaf)
    return {"node_id": node_id, "code": code, "serial": crypto.serial_hex(leaf), "modules": modules}


def grant(owner_dir, node_id, module, capability, tier, seconds) -> dict:
    module = authority.check_module_name(module.strip())
    capability = authority.check_capability_name(capability.strip())
    key, _ = _issuer(Path(owner_dir))
    return authority.make_grant(key, "g-" + secrets.token_hex(6), node_id, module, capability, tier, int(seconds))


def approve(owner_dir, *, kind, node_id, module, capability, command_id, params=None, seconds=120) -> dict:
    d = Path(owner_dir)
    key = crypto.load_key(d / "approver" / "owner.key")
    cert = crypto.load_cert(d / "approver" / "owner.crt")
    phash = crypto.payload_hash(node_id, module, capability, params or {})
    return authority.make_approval(key, cert, kind=kind, node_id=node_id, module=module,
                                   capability=capability, command_id=command_id, phash=phash, seconds=seconds)


def revoke(owner_dir, grants: list[str] = (), certs: list[str] = ()) -> dict:
    d = Path(owner_dir)
    key, _ = _issuer(d)
    st = json.loads((d / "issuer" / "state.json").read_text())
    st["seq"] += 1
    st["grants"] = sorted(set(st["grants"]) | set(grants))
    st["certs"] = sorted(set(st["certs"]) | set(certs))
    (d / "issuer" / "state.json").write_text(json.dumps(st))
    rev = authority.make_revocations(key, st["seq"], st["grants"], st["certs"])
    (d / "public" / "revocations.json").write_text(json.dumps(rev, indent=1))
    return rev


def copy_public(owner_dir, target_dir, include_revocations=False) -> None:
    pub = Path(owner_dir) / "public"
    t = Path(target_dir)
    t.mkdir(parents=True, exist_ok=True)
    for n in ("root.crt", "issuer.crt") + (("revocations.json",) if include_revocations else ()):
        shutil.copy(pub / n, t / n)
