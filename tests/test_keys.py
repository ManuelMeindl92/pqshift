import base64
import struct
from pathlib import Path

from pqshift import asn1
from pqshift.engine import scan

FIX = Path(__file__).parent / "fixtures"


def _s(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def _rsa_blob(bits: int = 3072) -> bytes:
    n = (1 << (bits - 1)) | 1
    return _s(b"ssh-rsa") + _s(b"\x01\x00\x01") + _s(b"\x00" + n.to_bytes(bits // 8, "big"))


def test_weak_rsa_cert_with_sha1_signature():
    der = next(asn1.iter_pem_blocks((FIX / "weak_rsa1024_sha1.crt").read_text()))[1]
    cert = asn1.parse_certificate(der)
    assert cert.key.algorithm == "RSA" and cert.key.bits == 1024
    assert cert.signature_algorithm == "sha1WithRSAEncryption"
    assert cert.subject_cn == "weak.example" and cert.self_signed

    ids = {f.rule_id for f in scan([str(FIX / "weak_rsa1024_sha1.crt")]).findings}
    assert {"PQS602", "PQS603"} <= ids


def test_ec_certificates_pem_and_der():
    res = scan([str(FIX / "ec_p384.crt"), str(FIX / "ec_p256.der")])
    algs = sorted(f.algorithm for f in res.findings if f.rule_id == "PQS601")
    assert algs == ["ECDSA P-256", "ECDSA P-384"]


def test_ed25519_public_key():
    res = scan([str(FIX / "ed25519_pub.pem")])
    assert [(f.rule_id, f.algorithm) for f in res.findings] == [("PQS612", "Ed25519")]


def test_ssh_public_key_line(tmp_path):
    p = tmp_path / "authorized_keys"
    p.write_text("ssh-rsa " + base64.b64encode(_rsa_blob()).decode() + " user@host\n")
    [f] = scan([str(p)]).findings
    assert f.rule_id == "PQS612" and f.algorithm == "RSA-3072"


def test_openssh_private_key(tmp_path):
    raw = (b"openssh-key-v1\x00" + _s(b"none") + _s(b"none") + _s(b"")
           + struct.pack(">I", 1) + _s(_rsa_blob(2048)) + _s(b"\x00" * 16))
    body = base64.encodebytes(raw).decode()
    p = tmp_path / "id_rsa"
    p.write_text(f"-----BEGIN OPENSSH PRIVATE KEY-----\n{body}-----END OPENSSH PRIVATE KEY-----\n")
    ids = sorted((f.rule_id, f.algorithm) for f in scan([str(p)]).findings)
    assert ids == [("PQS611", "RSA-2048"), ("PQS612", "RSA-2048")]


def test_garbage_pem_does_not_crash(tmp_path):
    p = tmp_path / "broken.pem"
    p.write_text("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
    res = scan([str(p)])
    assert res.findings == [] and res.errors == []


def test_oid_decoding():
    assert asn1.decode_oid(bytes.fromhex("2a864886f70d010101")) == "1.2.840.113549.1.1.1"
    assert asn1.decode_oid(bytes.fromhex("608648016503040302")) == "2.16.840.1.101.3.4.3.2"


def test_trust_bundle_is_collapsed(tmp_path):
    pem = (FIX / "ec_p384.crt").read_text()
    p = tmp_path / "cacert.pem"
    p.write_text(pem * 12)
    findings = scan([str(p)]).findings
    assert len(findings) == 1
    assert findings[0].algorithm == "CA trust bundle" and findings[0].severity.value == "low"
