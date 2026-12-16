"""Which TLS 1.3 key-exchange groups does a server accept?

Python's ssl module cannot choose the groups of its ClientHello, so this sends a
minimal one by hand. It lists exactly one group and no key share. A TLS 1.3 server
that supports the group must answer with a HelloRetryRequest naming it (RFC 8446,
4.1.4); one that does not support it ends the handshake. No key material is ever
generated, so the probe needs no post-quantum crypto on this side.
"""
from __future__ import annotations

import ipaddress
import os
import socket
import struct
from typing import Dict, Optional, Tuple, Union

X25519MLKEM768 = 0x11EC
SECP256R1MLKEM768 = 0x11EB
SECP384R1MLKEM1024 = 0x11ED
X25519 = 0x001D
SECP256R1 = 0x0017
SECP384R1 = 0x0018
SECP521R1 = 0x0019
X448 = 0x001E
# One control ClientHello lists them all: any HelloRetryRequest shows that the probe works.
CLASSICAL = (X25519, SECP256R1, SECP384R1, SECP521R1, X448)

PQ_GROUPS: Dict[int, str] = {
    X25519MLKEM768: "X25519MLKEM768",
    SECP256R1MLKEM768: "SecP256r1MLKEM768",
    SECP384R1MLKEM1024: "SecP384r1MLKEM1024",
}
# SHA-256("HelloRetryRequest"): the fixed random value that marks a HelloRetryRequest
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
SIG_ALGS = (0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0808,
            0x0401, 0x0501, 0x0601)
MAX_RESPONSE = 1 << 16

ACCEPTED, REJECTED, NO_TLS13, UNKNOWN = "accepted", "rejected", "no-tls1.3", "unknown"


def _vec8(b: bytes) -> bytes:
    return struct.pack(">B", len(b)) + b


def _vec16(b: bytes) -> bytes:
    return struct.pack(">H", len(b)) + b


def _ext(kind: int, body: bytes) -> bytes:
    return struct.pack(">H", kind) + _vec16(body)


def _groups(group: Union[int, Tuple[int, ...]]) -> Tuple[int, ...]:
    return (group,) if isinstance(group, int) else tuple(group)


def client_hello(host: str, group: Union[int, Tuple[int, ...]]) -> bytes:
    exts = b""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        try:
            name = host.encode("idna")
        except UnicodeError:
            name = b""
        if name:
            exts += _ext(0x0000, _vec16(b"\x00" + _vec16(name)))  # server_name
    exts += _ext(0x000A, _vec16(b"".join(struct.pack(">H", g) for g in _groups(group))))
    exts += _ext(0x000D, _vec16(b"".join(struct.pack(">H", s) for s in SIG_ALGS)))
    exts += _ext(0x002B, _vec8(b"\x03\x04"))  # supported_versions: TLS 1.3 only
    exts += _ext(0x002D, _vec8(b"\x01"))  # psk_key_exchange_modes: psk_dhe_ke
    exts += _ext(0x0033, _vec16(b""))  # key_share: none, so the server has to ask
    body = (b"\x03\x03" + os.urandom(32) + _vec8(os.urandom(32))
            + _vec16(b"\x13\x01\x13\x02\x13\x03") + b"\x01\x00" + _vec16(exts))
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + _vec16(handshake)


def classify(data: bytes, group: Union[int, Tuple[int, ...]]) -> str:
    """Interpret the server's first records."""
    if len(data) < 5:
        return UNKNOWN  # silence, timeout or reset: no evidence either way
    kind = data[0]
    if kind == 0x15:  # alert, e.g. handshake_failure
        return REJECTED
    if kind != 0x16:
        return UNKNOWN
    payload = b""
    pos = 0
    while pos + 5 <= len(data) and data[pos] == 0x16:  # ServerHello may span records
        size = struct.unpack(">H", data[pos + 3:pos + 5])[0]
        payload += data[pos + 5:pos + 5 + size]
        pos += 5 + size
    try:
        return _classify_server_hello(payload, group)
    except (IndexError, struct.error):
        return UNKNOWN


def _classify_server_hello(msg: bytes, group: Union[int, Tuple[int, ...]]) -> str:
    if msg[0] != 0x02:
        return UNKNOWN
    body = msg[4:4 + int.from_bytes(msg[1:4], "big")]
    random = body[2:34]
    pos = 34
    pos += 1 + body[pos]  # legacy_session_id
    pos += 3  # cipher suite, compression
    if pos + 2 > len(body):
        return NO_TLS13  # no extensions at all: TLS 1.2 or older
    end = pos + 2 + struct.unpack(">H", body[pos:pos + 2])[0]
    pos += 2
    exts = {}
    while pos + 4 <= end:
        kind, size = struct.unpack(">HH", body[pos:pos + 4])
        exts[kind] = body[pos + 4:pos + 4 + size]
        pos += 4 + size
    if exts.get(0x002B) != b"\x03\x04":
        return NO_TLS13
    named = exts.get(0x0033, b"")[:2]
    if random == HRR_RANDOM and any(named == struct.pack(">H", g) for g in _groups(group)):
        return ACCEPTED
    return UNKNOWN


def _read(sock: socket.socket) -> bytes:
    data = b""
    while len(data) < MAX_RESPONSE:
        if len(data) >= 5:
            need = 5 + struct.unpack(">H", data[3:5])[0]
            if len(data) >= need:
                break  # one full record: enough for an alert or a ServerHello
        try:
            chunk = sock.recv(4096)
        except (TimeoutError, ConnectionResetError):
            break
        if not chunk:
            break
        data += chunk
    return data


def probe(host: str, port: int, group: Union[int, Tuple[int, ...]],
          timeout: float = 8.0) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(client_hello(host, group))
            return classify(_read(sock), group)
    except OSError:
        return UNKNOWN


def offered_groups(host: str, port: int,
                   timeout: float = 8.0) -> Optional[Dict[str, Optional[bool]]]:
    """Map each post-quantum group to True (accepted), False (rejected) or None (the
    probe cannot tell). Returns None when nothing can be said at all.

    A "no" needs three things: the server refused with an alert, it refused again when
    asked a second time, and the probe demonstrably works with this server (another
    group was accepted, or a classical ClientHello sent *afterwards* got its
    HelloRetryRequest). Timeouts, resets and silent closes never count as a "no": a rate
    limiter or a busy load balancer produces exactly those.
    """
    result: Dict[str, Optional[bool]] = {}
    refused = []
    for code, name in PQ_GROUPS.items():
        answer = probe(host, port, code, timeout)
        if answer != ACCEPTED:
            answer = probe(host, port, code, timeout)  # ask again before believing it
        if answer == ACCEPTED:
            result[name] = True
        else:
            result[name] = None
            if answer == REJECTED:
                refused.append(name)
    # An accepted group already shows that the probe works with this server.
    if refused and (any(result.values())
                    or probe(host, port, CLASSICAL, timeout) == ACCEPTED):
        for name in refused:
            result[name] = False
    if all(v is None for v in result.values()):
        return None
    return result
