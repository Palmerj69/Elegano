"""Seeker Certificates, signing and verification.

Trust layout (Book Two, baseline section 8):
  Seeker Root of Trust  -> self-signed, kept offline by the owner, signs only the issuer and owner certs.
  Issuer                -> separately protected, signs Seeker Certificates, grants and revocation lists.
  Owner approval cert   -> signed by the root, used for A3 approvals and clearing stops.
  Core / node certs     -> signed by the issuer. Identity only, never permission.

Seeker Core holds its own key and the *public* issuer and root certs. It never holds
the root or issuer private keys, so it cannot mint certificates, grants or approvals.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROLE_PREFIX = "elegana:role:"
MODULE_PREFIX = "elegana:module:"
CORE_HOSTNAME = "seeker-core"


# ---------- canonical JSON and hashing ----------

def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def payload_hash(node_id: str, module: str, capability: str, params: dict) -> str:
    """Binds a command ID to its exact contents."""
    return sha256_hex(canonical({"node_id": node_id, "module": module,
                                 "capability": capability, "params": params}))


# ---------- keys ----------

def gen_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def save_key(path: Path, key) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    data = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def load_key(path: Path):
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=None)


def save_cert(path: Path, cert: x509.Certificate) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def load_cert(path: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(Path(path).read_bytes())


def cert_pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def cert_from_pem(pem: str) -> x509.Certificate:
    return x509.load_pem_x509_certificate(pem.encode())


def cert_from_der(der: bytes) -> x509.Certificate:
    return x509.load_der_x509_certificate(der)


def pairing_code(public_key) -> str:
    """Short code both sides display during pairing (compare by eye)."""
    der = public_key.public_bytes(serialization.Encoding.DER,
                                  serialization.PublicFormat.SubjectPublicKeyInfo)
    n = int.from_bytes(hashlib.sha256(der).digest()[:5], "big") % 10**9
    s = f"{n:09d}"
    return f"{s[:3]}-{s[3:6]}-{s[6:]}"


# ---------- certificate building ----------

def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Elegana household"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _ca_builder(subject: x509.Name, issuer: x509.Name, pub, issuer_pub, days: int, pathlen: int):
    return (x509.CertificateBuilder()
            .subject_name(subject).issuer_name(issuer).public_key(pub)
            .serial_number(x509.random_serial_number())
            .not_valid_before(_now() - dt.timedelta(minutes=5))
            .not_valid_after(_now() + dt.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=pathlen), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                         content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_pub), critical=False))


def make_root(key, name: str = "Seeker Root of Trust", days: int = 3650) -> x509.Certificate:
    b = _ca_builder(_name(name), _name(name), key.public_key(), key.public_key(), days, pathlen=1)
    return b.sign(key, hashes.SHA256())


def make_issuer(issuer_pub, root_key, root_cert, days: int = 730) -> x509.Certificate:
    b = _ca_builder(_name("Seeker Issuer"), root_cert.subject, issuer_pub,
                    root_key.public_key(), days, pathlen=0)
    return b.sign(root_key, hashes.SHA256())


def make_csr(key, common_name: str) -> x509.CertificateSigningRequest:
    return (x509.CertificateSigningRequestBuilder().subject_name(_name(common_name))
            .sign(key, hashes.SHA256()))


def save_csr(path: Path, csr) -> None:
    path.write_bytes(csr.public_bytes(serialization.Encoding.PEM))


def load_csr(path: Path) -> x509.CertificateSigningRequest:
    csr = x509.load_pem_x509_csr(Path(path).read_bytes())
    if not csr.is_signature_valid:
        raise ValueError("CSR signature invalid")
    return csr


def issue_leaf(signer_key, signer_cert, subject_pub, common_name: str, role: str,
               modules: list[str] | None = None, days: int = 90) -> x509.Certificate:
    """Seeker Certificate for core, node or owner. Role and hostable modules live in SAN URIs."""
    uris = [x509.UniformResourceIdentifier(ROLE_PREFIX + role)]
    uris += [x509.UniformResourceIdentifier(MODULE_PREFIX + m) for m in (modules or [])]
    sans: list = list(uris)
    if role == "core":
        sans.append(x509.DNSName(CORE_HOSTNAME))
    eku = {"core": [ExtendedKeyUsageOID.SERVER_AUTH],
           "node": [ExtendedKeyUsageOID.CLIENT_AUTH],
           "owner": [ExtendedKeyUsageOID.CLIENT_AUTH]}[role]
    b = (x509.CertificateBuilder()
         .subject_name(_name(common_name)).issuer_name(signer_cert.subject)
         .public_key(subject_pub).serial_number(x509.random_serial_number())
         .not_valid_before(_now() - dt.timedelta(minutes=5))
         .not_valid_after(_now() + dt.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=False, crl_sign=False,
                                      content_commitment=False, key_encipherment=False,
                                      data_encipherment=False, key_agreement=False,
                                      encipher_only=False, decipher_only=False), critical=True)
         .add_extension(x509.ExtendedKeyUsage(eku), critical=False)
         .add_extension(x509.SubjectAlternativeName(sans), critical=False)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(subject_pub), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer_cert.public_key()),
                        critical=False))
    return b.sign(signer_key, hashes.SHA256())


# ---------- certificate inspection ----------

def common_name(cert) -> str:
    return cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value


def _uris(cert) -> list[str]:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    return san.get_values_for_type(x509.UniformResourceIdentifier)


def cert_role(cert) -> str | None:
    for u in _uris(cert):
        if u.startswith(ROLE_PREFIX):
            return u[len(ROLE_PREFIX):]
    return None


def cert_modules(cert) -> set[str]:
    return {u[len(MODULE_PREFIX):] for u in _uris(cert) if u.startswith(MODULE_PREFIX)}


def serial_hex(cert) -> str:
    return format(cert.serial_number, "x")


def verify_issued_by(cert, issuer_cert, at: dt.datetime | None = None) -> None:
    """Raises if cert is not directly signed by issuer_cert or is outside its validity."""
    at = at or _now()
    cert.verify_directly_issued_by(issuer_cert)
    if not (cert.not_valid_before_utc <= at <= cert.not_valid_after_utc):
        raise ValueError("certificate outside validity period")


# ---------- signed objects (grants, approvals, revocation lists) ----------

def sign_obj(key, payload: dict, signer_cert=None) -> dict:
    sig = key.sign(canonical(payload), ec.ECDSA(hashes.SHA256()))
    out = {"payload": payload, "sig": base64.b64encode(sig).decode()}
    if signer_cert is not None:
        out["signer_cert"] = cert_pem(signer_cert)
    return out


def verify_obj(public_key, signed: dict) -> dict:
    try:
        public_key.verify(base64.b64decode(signed["sig"]), canonical(signed["payload"]),
                          ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, KeyError, ValueError, TypeError) as e:
        raise ValueError("bad signature") from e
    return signed["payload"]
