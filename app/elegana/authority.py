"""Action tiers, grants, approvals and revocations — shared verification rules.

Both Seeker Core and every Seed Node run these checks independently. Core checking a
grant does not make it valid for the node; the node checks again against its own pins
(baseline section 7: a valid Core message is not sufficient authorization).
"""
from __future__ import annotations

import datetime as dt
import re
import time

from . import crypto

# Book Two 10.2 — action tiers use the Design Book's names.
TIERS = {"A0": 0, "A1": 1, "A2": 2, "A3": 3}
TIER_NAMES = {"A0": "Inform", "A1": "Routine", "A2": "Guarded", "A3": "Critical"}

# Manifest safety class sets the minimum tier (Design Book, Seeker Core Autonomy).
SAFETY_FLOOR = {"none": "A1", "guarded": "A2", "safety-critical": "A3"}

# Proposed maximum grant lifetimes (seconds). Higher risk, shorter window (baseline section 4).
# These are prototype values; final lifetimes remain an open item (baseline section 9).
MAX_LIFETIME = {"A0": 7 * 86400, "A1": 86400, "A2": 3600, "A3": 900}

APPROVAL_MAX_LIFETIME = 300


class Denied(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def now() -> float:
    return time.time()


def tier_at_least(tier: str, floor: str) -> bool:
    return TIERS[tier] >= TIERS[floor]


# ---------- grant tokens (signed by the issuer) ----------

def make_grant(issuer_key, grant_id: str, node_id: str, module: str, capability: str,
               tier: str, seconds: int, issued_at: float | None = None) -> dict:
    if tier not in TIERS:
        raise ValueError(f"unknown tier {tier}")
    if seconds <= 0 or seconds > MAX_LIFETIME[tier]:
        raise ValueError(f"lifetime for {tier} must be 1..{MAX_LIFETIME[tier]} seconds")
    t = issued_at if issued_at is not None else now()
    payload = {"type": "grant", "grant_id": grant_id, "node_id": node_id, "module": module,
               "capability": capability, "tier": tier, "issued_at": t, "expires_at": t + seconds}
    return crypto.sign_obj(issuer_key, payload)


def check_grant(token: dict, issuer_cert, *, node_id: str, module: str, capability: str,
                floor: str, revoked_grants: set[str], at: float | None = None) -> dict:
    at = at if at is not None else now()
    try:
        g = crypto.verify_obj(issuer_cert.public_key(), token)
    except ValueError:
        raise Denied("grant_signature_invalid")
    if g.get("type") != "grant":
        raise Denied("not_a_grant")
    if (g["node_id"], g["module"], g["capability"]) != (node_id, module, capability):
        raise Denied("grant_scope_mismatch")
    if g["tier"] not in TIERS or not tier_at_least(g["tier"], floor):
        raise Denied("grant_tier_below_safety_floor")
    if g["expires_at"] - g["issued_at"] > MAX_LIFETIME[g["tier"]]:
        raise Denied("grant_lifetime_exceeds_tier_cap")
    if g["grant_id"] in revoked_grants:
        raise Denied("grant_revoked")
    if at < g["issued_at"] - 60:
        raise Denied("grant_not_yet_valid")
    if at >= g["expires_at"]:
        raise Denied("grant_expired")
    return g


# ---------- owner approvals (signed by the owner cert, which the root signed) ----------

def make_approval(owner_key, owner_cert, *, kind: str, node_id: str, module: str,
                  capability: str, command_id: str, phash: str, seconds: int = 120) -> dict:
    if seconds > APPROVAL_MAX_LIFETIME:
        raise ValueError("approval lifetime too long")
    t = now()
    payload = {"type": "approval", "kind": kind, "node_id": node_id, "module": module,
               "capability": capability, "command_id": command_id, "payload_hash": phash,
               "issued_at": t, "expires_at": t + seconds}
    return crypto.sign_obj(owner_key, payload, signer_cert=owner_cert)


def check_approval(approval: dict | None, root_cert, *, kind: str, node_id: str, module: str,
                   capability: str, command_id: str, phash: str, at: float | None = None) -> dict:
    at = at if at is not None else now()
    if not approval:
        raise Denied("owner_approval_required")
    try:
        owner_cert = crypto.cert_from_pem(approval["signer_cert"])
        crypto.verify_issued_by(owner_cert, root_cert)
    except Exception:
        raise Denied("approval_signer_not_from_root")
    if crypto.cert_role(owner_cert) != "owner":
        raise Denied("approval_signer_not_owner")
    try:
        a = crypto.verify_obj(owner_cert.public_key(), approval)
    except ValueError:
        raise Denied("approval_signature_invalid")
    want = {"type": "approval", "kind": kind, "node_id": node_id, "module": module,
            "capability": capability, "command_id": command_id, "payload_hash": phash}
    if any(a.get(k) != v for k, v in want.items()):
        raise Denied("approval_scope_mismatch")
    if at >= a["expires_at"] or a["expires_at"] - a["issued_at"] > APPROVAL_MAX_LIFETIME:
        raise Denied("approval_expired")
    return a


# ---------- revocation lists (signed by the issuer) ----------

def make_revocations(issuer_key, seq: int, grants: list[str], certs: list[str]) -> dict:
    payload = {"type": "revocations", "seq": seq, "grants": sorted(set(grants)),
               "certs": sorted(set(certs)), "issued_at": now()}
    return crypto.sign_obj(issuer_key, payload)


def check_revocations(signed: dict, issuer_cert) -> dict:
    try:
        r = crypto.verify_obj(issuer_cert.public_key(), signed)
    except ValueError:
        raise Denied("revocation_list_signature_invalid")
    if r.get("type") != "revocations":
        raise Denied("not_a_revocation_list")
    return r


MODULE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*(\.[a-z0-9][a-z0-9_-]*)*$")
CAPABILITY_RE = re.compile(r"^[a-z0-9][a-z0-9_]*$")
NAME_MAX = 31  # matches the fixed-size fields in the ESP32 firmware


def check_module_name(name: str) -> str:
    if not isinstance(name, str) or len(name) > NAME_MAX or not MODULE_RE.match(name):
        raise Denied("malformed_module_name")
    return name


def check_capability_name(name: str) -> str:
    if not isinstance(name, str) or len(name) > NAME_MAX or not CAPABILITY_RE.match(name):
        raise Denied("malformed_capability_name")
    return name


def parse_module_list(text: str) -> list[str]:
    """Comma-separated module list. Whitespace is stripped; empty or malformed names are refused."""
    out = [m.strip() for m in text.split(",")]
    if any(not m for m in out):
        raise Denied("empty_module_name")
    return [check_module_name(m) for m in out]


def parse_scope(scope: str) -> tuple[str, str]:
    """Stop scopes: "*", "<module>" or "<module>/<capability>".

    Module IDs contain dots, so dots are never used as the separator. Anything that
    doesn't match the format exactly is refused rather than guessed at.
    """
    if not isinstance(scope, str):
        raise Denied("malformed_scope")
    if scope == "*":
        return "*", "*"
    parts = scope.split("/")
    if len(parts) == 1:
        return check_module_name(parts[0]), "*"
    if len(parts) == 2:
        return check_module_name(parts[0]), check_capability_name(parts[1])
    raise Denied("malformed_scope")


def resolve_scope(module: str, capability: str, declared: set[tuple[str, str]]) -> tuple[str, str]:
    """Fail closed: a stop must match something that exists, or it is refused loudly."""
    if module == "*":
        if capability != "*":
            raise Denied("malformed_scope")
        return module, capability
    check_module_name(module)
    if not any(m == module for m, _ in declared):
        raise Denied("unknown_scope")
    if capability != "*":
        check_capability_name(capability)
        if (module, capability) not in declared:
            raise Denied("unknown_scope")
    return module, capability


def node_scope(module: str, capability: str) -> str:
    if module == "*":
        return "*"
    return module if capability == "*" else f"{module}/{capability}"


def iso(t: float) -> str:
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).isoformat(timespec="seconds")
