"""Length-prefixed JSON frames over the mutually authenticated TLS connection."""
from __future__ import annotations

import asyncio
import json
import struct

MAX_FRAME = 64 * 1024
PROTOCOL = "umi.1"


async def send(writer: asyncio.StreamWriter, msg: dict) -> None:
    data = json.dumps({"v": PROTOCOL, **msg}, separators=(",", ":")).encode()
    if len(data) > MAX_FRAME:
        raise ValueError("frame too large")
    writer.write(struct.pack(">I", len(data)) + data)
    await writer.drain()


async def recv(reader: asyncio.StreamReader) -> dict:
    hdr = await reader.readexactly(4)
    (n,) = struct.unpack(">I", hdr)
    if n > MAX_FRAME:
        raise ValueError("frame too large")
    msg = json.loads(await reader.readexactly(n))
    if msg.get("v") != PROTOCOL:
        raise ValueError("unsupported protocol version")
    return msg


def require_tls13() -> None:
    """Seeker Core and Seed Nodes only speak TLS 1.3 (Book Two). Refuse to start without it."""
    import ssl
    import sys
    if not getattr(ssl, "HAS_TLSv1_3", False):
        raise SystemExit(
            f"refused: this Python ({sys.version.split()[0]}, {ssl.OPENSSL_VERSION}) has no TLS 1.3 support. "
            "Use a Python built with OpenSSL, such as the python.org installer, Homebrew or uv. "
            "Apple's /usr/bin/python3 uses LibreSSL 2.8.3 and can't run Seeker Core or a node.")
