"""Live TLS check: hybrid group probe and certificate chain, without a network.

The .bin fixtures are real first answers to tlsprobe.client_hello(), recorded from
OpenSSL 3.5 (via Node.js 22) and Go 1.24 servers.
"""

import random
import socket
import struct
import threading
from pathlib import Path

import pytest

from pqshift import asn1, tlsprobe
from pqshift.models import ScanResult
from pqshift.reporters import verdict
from pqshift.scanners import tls

FIX = Path(__file__).parent / "fixtures"
RECORDED = {p.stem: p.read_bytes() for p in (FIX / "tls").glob("*.bin")}


def _extensions(hello: bytes) -> dict:
    body = hello[9:]
    pos = 2 + 32
    pos += 1 + body[pos]  # session id
    pos += 2 + struct.unpack(">H", body[pos:pos + 2])[0]  # cipher suites
    pos += 1 + body[pos]  # compression
    end = pos + 2 + struct.unpack(">H", body[pos:pos + 2])[0]
    pos += 2
    exts = {}
    while pos < end:
        kind, size = struct.unpack(">HH", body[pos:pos + 4])
        exts[kind] = body[pos + 4:pos + 4 + size]
        pos += 4 + size
    return exts


def test_client_hello_offers_one_group_and_no_key_share():
    hello = tlsprobe.client_hello("shop.example", tlsprobe.SECP256R1MLKEM768)
    assert hello[0] == 0x16 and hello[5] == 0x01
    exts = _extensions(hello)
    assert exts[0x000A] == b"\x00\x02\x11\xeb"  # supported_groups: only this one
    assert exts[0x0033] == b"\x00\x00"  # key_share: empty
    assert exts[0x002B] == b"\x02\x03\x04"  # TLS 1.3 only
    assert b"shop.example" in exts[0x0000]
    assert 0x0000 not in _extensions(tlsprobe.client_hello("192.0.2.1", tlsprobe.X25519))


@pytest.mark.parametrize("name, group, expected", [
    ("openssl35_hrr_x25519mlkem768", tlsprobe.X25519MLKEM768, "accepted"),
    ("openssl35_hrr_secp384r1mlkem1024", tlsprobe.SECP384R1MLKEM1024, "accepted"),
    ("go124_hrr_x25519mlkem768", tlsprobe.X25519MLKEM768, "accepted"),
    ("openssl35_alert_unsupported_group", tlsprobe.X25519MLKEM768, "rejected"),
    ("go124_alert_unsupported_group", tlsprobe.X25519MLKEM768, "rejected"),
    ("openssl35_tls12_only", tlsprobe.X25519MLKEM768, "rejected"),
    # a retry request naming another group is not a yes
    ("openssl35_hrr_x25519mlkem768", tlsprobe.SECP256R1MLKEM768, "unknown"),
])
def test_recorded_server_answers(name, group, expected):
    assert tlsprobe.classify(RECORDED[name], group) == expected


def test_mangled_answers_never_crash():
    rnd = random.Random(17)
    seed = RECORDED["openssl35_hrr_x25519mlkem768"]
    for _ in range(3000):
        data = bytearray(seed[:rnd.randrange(len(seed) + 1)])
        for _ in range(rnd.randrange(4)):
            if data:
                data[rnd.randrange(len(data))] = rnd.randrange(256)
        assert tlsprobe.classify(bytes(data), tlsprobe.X25519MLKEM768) in (
            "accepted", "rejected", "no-tls1.3", "unknown")


class FakeServer:
    """Answers each probe like a TLS 1.3 server that supports `groups`."""

    def __init__(self, groups):
        self.groups = set(groups)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        hrr = RECORDED["openssl35_hrr_x25519mlkem768"]
        alert = RECORDED["openssl35_alert_unsupported_group"]
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                group = struct.unpack(">H", _extensions(conn.recv(4096))[0x000A][2:4])[0]
                if group in self.groups:
                    conn.sendall(hrr.replace(b"\x00\x33\x00\x02\x11\xec",
                                             b"\x00\x33\x00\x02" + struct.pack(">H", group)))
                else:
                    conn.sendall(alert)

    def close(self):
        self.sock.close()


@pytest.mark.parametrize("supported, expected", [
    ({tlsprobe.X25519MLKEM768, tlsprobe.X25519},
     {"X25519MLKEM768": True, "SecP256r1MLKEM768": False, "SecP384r1MLKEM1024": False}),
    ({tlsprobe.SECP256R1MLKEM768, tlsprobe.SECP384R1MLKEM1024},
     {"X25519MLKEM768": False, "SecP256r1MLKEM768": True, "SecP384r1MLKEM1024": True}),
    ({tlsprobe.X25519, tlsprobe.SECP256R1},
     {"X25519MLKEM768": False, "SecP256r1MLKEM768": False, "SecP384r1MLKEM1024": False}),
    (set(), None),  # rejects even classical groups: the probe cannot tell
])
def test_offered_groups_against_a_fake_server(supported, expected):
    server = FakeServer(supported)
    try:
        assert tlsprobe.offered_groups("127.0.0.1", server.port, timeout=3) == expected
    finally:
        server.close()


def test_unreachable_server_is_unknown():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert tlsprobe.probe("127.0.0.1", port, tlsprobe.X25519, timeout=2) == "unknown"


def _ders(name):
    return [der for _, der, _ in asn1.iter_pem_blocks((FIX / "p256" / name).read_text())]


def test_chain_from_the_server_is_judged_as_a_chain():
    found = tls._chain_findings(_ders("fullchain_p256.pem"), "shop.example:443")
    assert [(f.rule_id, f.snippet) for f in found
            if f.rule_id in ("PQS605", "PQS606")] == [("PQS605", "chain[1] Test Int P256")]
    # only the server certificate (Python < 3.13): the signature still reveals a P-256 issuer
    found = tls._chain_findings(_ders("fullchain_p256.pem")[:1], "shop.example:443")
    assert [f.rule_id for f in found if f.rule_id == "PQS606"] == ["PQS606"]


def test_group_findings():
    groups = {"X25519MLKEM768": True, "SecP256r1MLKEM768": False, "SecP384r1MLKEM1024": False}
    (ok,) = tls._group_findings("h:443", "TLSv1.3", groups)
    assert ok.rule_id == "PQS624" and ok.algorithm == "X25519MLKEM768"
    assert "not SecP256r1MLKEM768, SecP384r1MLKEM1024" in ok.message
    (bad,) = tls._group_findings("h:443", "TLSv1.3", dict.fromkeys(groups, False))
    assert bad.rule_id == "PQS622" and bad.algorithm == "TLS 1.3 without ML-KEM"
    (old,) = tls._group_findings("h:443", "TLSv1.2", None)
    assert old.rule_id == "PQS622" and "TLS 1.3" in old.message
    assert tls._group_findings("h:443", "TLSv1.3", None) == []


def test_scan_tls_end_to_end(monkeypatch):
    chain = _ders("fullchain_p384.pem")
    monkeypatch.setattr(tls, "_handshake",
                        lambda h, p, t: (chain, "TLSv1.3", "TLS_AES_256_GCM_SHA384"))
    monkeypatch.setattr(tlsprobe, "offered_groups",
                        lambda h, p, t: {"X25519MLKEM768": True, "SecP256r1MLKEM768": True,
                                         "SecP384r1MLKEM1024": False})
    found = tls.scan_tls("shop.example", timeout=1)
    ids = {f.rule_id for f in found}
    assert "PQS624" in ids and not ids & {"PQS605", "PQS606", "PQS622"}
    result = ScanResult(targets=["shop.example"], findings=found)
    assert verdict(result).startswith("Migration in progress")
