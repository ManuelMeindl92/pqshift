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


# ---------------------------------------------------------------- P-256 CA distrust
P256 = FIX / "p256"


def _ids_by_line(name):
    return sorted((f.rule_id, f.line) for f in scan([str(P256 / name)]).findings
                  if f.rule_id in ("PQS605", "PQS606"))


def test_p256_intermediate_in_fullchain_is_flagged():
    # leaf (line 1) issued by an intermediate with a P-256 key (line 12)
    assert _ids_by_line("fullchain_p256.pem") == [("PQS605", 12)]


def test_p384_chain_is_clean():
    # P-384 root -> P-384 intermediate -> leaf, signed with SHA-256 (the OpenSSL default)
    assert _ids_by_line("fullchain_p384.pem") == []


def test_leaf_from_a_p384_ca_signed_with_sha256_is_not_flagged():
    # the issuer is not in the file, but its signature is 48 bytes wide: P-384, not P-256
    assert _ids_by_line("leaf_from_p384_ca.pem") == []


def test_leaf_without_its_issuer_is_a_medium_hint():
    res = scan([str(P256 / "cert_only.pem")])
    hits = [f for f in res.findings if f.rule_id == "PQS606"]
    assert len(hits) == 1 and hits[0].confidence == "medium"
    assert "Test Int P256" in hits[0].message


def test_cert_expiring_before_the_cutoff_is_ignored():
    assert _ids_by_line("short.pem") == []


def test_private_p256_root_is_not_flagged():
    # self-signed roots are usually private CAs, which the browser change leaves alone
    assert _ids_by_line("root_p256.pem") == []


def test_public_p256_root_is_flagged():
    res = scan([str(P256 / "public_amazon_root_ca_3.pem")])
    hits = [f for f in res.findings if f.rule_id == "PQS605"]
    assert len(hits) == 1 and "Amazon Root CA 3" in hits[0].message
    assert "23 February 2027" in hits[0].message


def test_public_p256_root_in_a_trust_bundle_is_summarised(tmp_path):
    roots = [(P256 / n).read_text() for n in ("public_amazon_root_ca_3.pem", "root_p256.pem")]
    bundle = tmp_path / "ca-bundle.crt"
    bundle.write_text("".join(roots * 6), encoding="utf-8")
    found = scan([str(bundle)]).findings
    assert [f.algorithm for f in found] == ["CA trust bundle"]
    assert "6 of them are public P-256 roots" in found[0].message


def test_intermediate_under_a_p256_root_gets_a_hint():
    assert _ids_by_line("int384_from_p256_root.pem") == [("PQS606", 1)]
    # also when the P-256 root signed with SHA-384: the signature size gives it away
    assert _ids_by_line("int384_sha384_from_p256_root.pem") == [("PQS606", 1)]


def test_signer_curve_comes_from_the_signature():
    def cert(name):
        return asn1.parse_certificate(next(asn1.iter_pem_blocks((P256 / name).read_text()))[1])

    assert cert("leaf_from_p384_ca.pem").signature_algorithm == "ecdsa-with-SHA256"
    assert cert("leaf_from_p384_ca.pem").issuer_curve == "P-384"
    assert cert("int384_sha384_from_p256_root.pem").issuer_curve == "P-256"
    assert cert("public_amazon_root_ca_3.pem").sha256.startswith("18ce6cfe7bf14e60")


def test_basic_constraints_are_parsed():
    def cert(name, i=0):
        blocks = list(asn1.iter_pem_blocks((P256 / name).read_text()))
        return asn1.parse_certificate(blocks[i][1])

    leaf, inter = cert("fullchain_p256.pem", 0), cert("fullchain_p256.pem", 1)
    assert leaf.is_ca is False and not leaf.ca
    assert inter.is_ca is True and inter.key.curve == "P-256"
    assert cert("root_p256.pem").ca and cert("root_p256.pem").self_signed
