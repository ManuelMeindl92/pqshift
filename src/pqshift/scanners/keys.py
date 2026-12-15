"""Certificates and key material: PEM, DER and OpenSSH formats."""

from __future__ import annotations

import base64
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .. import asn1
from ..asn1 import CertInfo, DERError, KeyInfo
from ..models import Finding, Primitive, Severity, Threat
from ..textutil import LineIndex
from . import make_finding

DER_EXTENSIONS = {".der", ".cer", ".crt"}
KEY_EXTENSIONS = {".pem", ".crt", ".cer", ".der", ".key", ".pub", ".p8", ".pk8"}
KEY_FILENAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "authorized_keys",
                 "known_hosts", "ssh_host_rsa_key", "ssh_host_ecdsa_key"}
SSH_PUB_RE = re.compile(
    r"^(?:\S+\s+)?(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp\d+|sk-[\w@.-]+)\s+([A-Za-z0-9+/=]{40,})",
    re.MULTILINE,
)
DEPRECATION = datetime(2030, 12, 31, tzinfo=timezone.utc)
P256_DISTRUST = datetime(2027, 3, 15, tzinfo=timezone.utc)
P256_REFS = [
    "https://blog.google/security/keeping-https-connections-safe-in-chrome/",
    "https://blogs.windows.com/msedgedev/2026/12/04/"
    "post-quantum-certificate-changes-coming-to-microsoft-edge/",
]
P256_WHY = ("Chrome and Edge reject TLS certificate chains that contain a CA with a P-256 key "
            "from 15 March 2027, and Windows plans to stop trusting P-256 roots on "
            "23 February 2027. This applies to CAs that chain to a public root; private, "
            "locally trusted CAs are not affected by the browser change.")
REPLACEMENT = "ML-DSA-65 certificate (or composite ML-DSA + ECDSA during transition)"


def is_key_candidate(path: Path) -> bool:
    return path.suffix.lower() in KEY_EXTENSIONS or path.name in KEY_FILENAMES


def _key_threat(key: KeyInfo) -> Threat:
    return Threat.NONE if key.quantum_safe else Threat.SHOR


def _p256_findings(cert: CertInfo, display: str, line: int, meta: dict,
                   issuer: Optional[CertInfo]) -> List[Finding]:
    """Chrome/Edge distrust of P-256 CA keys. Leaf keys are not affected."""
    if cert.not_after and cert.not_after < P256_DISTRUST:
        return []  # expires before the cutoff anyway
    name = cert.subject_cn or "unnamed"
    # Roots are skipped: a self-signed P-256 certificate in a repository or on a server is
    # almost always a private one, which the browser change does not affect, and public
    # roots arrive with OS and browser updates. Intermediates in a chain file are what
    # administrators deploy and can replace.
    if cert.ca and not cert.self_signed and cert.key.curve == "P-256":
        return [make_finding(
            "PQS605", display, line=line, algorithm="ECDSA P-256 (CA key)",
            primitive=Primitive.CERTIFICATE, threat=Threat.CLASSICAL,
            message=f"CA certificate '{name}' has an ECDSA P-256 key. " + P256_WHY,
            replacement="CA with a P-384 or RSA-3072+ key", references=P256_REFS, **meta)]
    # P-256 CAs sign with ecdsa-with-SHA256 and P-384 CAs with SHA-384, so the signature
    # algorithm points to the issuer's curve when the issuer itself is not in the file.
    if (not cert.self_signed and issuer is None
            and cert.signature_algorithm == "ecdsa-with-SHA256"):
        return [make_finding(
            "PQS606", display, line=line, algorithm="ECDSA issuer, probably P-256",
            primitive=Primitive.CERTIFICATE, threat=Threat.CLASSICAL,
            message=(f"{'CA certificate' if cert.ca else 'Certificate'} '{name}' is signed "
                     "with ecdsa-with-SHA256 by "
                     f"'{cert.issuer_cn or 'unknown'}', which usually means the issuing CA has "
                     "a P-256 key. The issuer is not in this file, so check it. " + P256_WHY),
            replacement="CA with a P-384 or RSA-3072+ key", references=P256_REFS,
            confidence="medium", **meta)]
    return []


def _cert_findings(cert: CertInfo, display: str, line: int,
                   issuer: Optional[CertInfo] = None) -> List[Finding]:
    out: List[Finding] = []
    meta = dict(
        subject=cert.subject_cn,
        issuer=cert.issuer_cn,
        not_after=cert.not_after.isoformat() if cert.not_after else None,
        signature_algorithm=cert.signature_algorithm,
        key=cert.key.label,
        key_bits=cert.key.bits or None,
    )
    who = f"Certificate '{cert.subject_cn or 'unnamed'}'"
    out.extend(_p256_findings(cert, display, line, meta, issuer))
    if cert.key.quantum_safe:
        return out
    if cert.key.algorithm.startswith("RSA") and 0 < cert.key.bits < 2048:
        out.append(make_finding(
            "PQS602", display, line=line, algorithm=cert.key.label,
            primitive=Primitive.CERTIFICATE, threat=Threat.CLASSICAL,
            message=f"{who} uses a {cert.key.bits}-bit RSA key, which is weak even classically.",
            replacement=REPLACEMENT, **meta))
    else:
        out.append(make_finding(
            "PQS601", display, line=line, algorithm=cert.key.label,
            primitive=Primitive.CERTIFICATE, threat=_key_threat(cert.key),
            message=f"{who} uses {cert.key.label}, which a quantum computer can break.",
            replacement=REPLACEMENT, **meta))
    sig = cert.signature_algorithm.lower()
    if sig.startswith(("md5", "sha1")) or "with-sha1" in sig:
        out.append(make_finding(
            "PQS603", display, line=line, algorithm=cert.signature_algorithm,
            primitive=Primitive.CERTIFICATE, threat=Threat.CLASSICAL,
            message=f"{who} is signed with {cert.signature_algorithm}.", **meta))
    if cert.not_after and cert.not_after > DEPRECATION:
        out.append(make_finding(
            "PQS604", display, line=line, algorithm=cert.key.label,
            primitive=Primitive.CERTIFICATE, threat=Threat.SHOR,
            message=(f"{who} is valid until {cert.not_after.date()}, past the point where "
                     "NIST deprecates RSA/ECC (2030) and disallows it (2035)."),
            replacement=REPLACEMENT, **meta))
    return out


def _key_finding(key: KeyInfo, display: str, line: int, private: bool) -> List[Finding]:
    out: List[Finding] = []
    if private:
        out.append(make_finding(
            "PQS611", display, line=line, algorithm=key.label, primitive=Primitive.KEY,
            threat=Threat.CLASSICAL,
            message="A private key is stored in the scanned tree. Treat it as compromised.",
            key=key.label))
    if not key.quantum_safe:
        out.append(make_finding(
            "PQS612", display, line=line, algorithm=key.label, primitive=Primitive.KEY,
            threat=Threat.SHOR,
            message=f"{key.label} key material is quantum-vulnerable.",
            replacement="ML-KEM-768 / ML-DSA-65 keys", key=key.label))
    return out


def _parse_block(label: str, der: bytes, display: str, line: int) -> List[Finding]:
    if label == "PUBLIC KEY":
        return _key_finding(asn1.parse_spki(asn1.read_tlv(der, 0)), display, line, False)
    if label == "RSA PUBLIC KEY":
        return _key_finding(KeyInfo("RSA", bits=asn1._rsa_bits(der)), display, line, False)
    if label == "PRIVATE KEY":
        return _key_finding(asn1.parse_pkcs8(der), display, line, True)
    if label == "RSA PRIVATE KEY":
        return _key_finding(asn1.parse_rsa_private(der), display, line, True)
    if label == "EC PRIVATE KEY":
        return _key_finding(asn1.parse_ec_private(der), display, line, True)
    if label == "DSA PRIVATE KEY":
        return _key_finding(KeyInfo("DSA"), display, line, True)
    if label == "OPENSSH PRIVATE KEY":
        return _key_finding(asn1.parse_openssh_private(der), display, line, True)
    if label == "ENCRYPTED PRIVATE KEY":
        return _key_finding(KeyInfo("encrypted"), display, line, True)
    return []


TRUST_BUNDLE_MIN = 10


def _collapse_trust_bundle(findings: List[Finding], display: str) -> List[Finding]:
    """A file with many certificates and no private key is a CA trust store
    (certifi, ca-certificates). Report it once instead of once per root."""
    certs = [f for f in findings if f.rule_id.startswith("PQS60")]
    roots = {f.line for f in certs}
    if len(roots) < TRUST_BUNDLE_MIN or any(f.rule_id == "PQS611" for f in findings):
        return findings
    vulnerable = len({f.line for f in certs if f.rule_id in ("PQS601", "PQS602")})
    algs = sorted({f.algorithm for f in certs if f.rule_id in ("PQS601", "PQS602")})
    summary = make_finding(
        "PQS601", display, line=1, algorithm="CA trust bundle",
        primitive=Primitive.CERTIFICATE, threat=Threat.SHOR, severity=Severity.LOW,
        message=(f"Trust store with {len(roots)} certificates, {vulnerable} using "
                 f"quantum-vulnerable keys ({', '.join(algs[:6])}). Update it from your OS or "
                 "certifi once PQC roots are published; no action needed in code."),
        replacement="Vendor-supplied PQC roots (when available)",
        certificates=len(roots), vulnerable=vulnerable)
    return [f for f in findings if not f.rule_id.startswith("PQS60")] + [summary]


def scan_keys(path: Path, display: str, text: str, raw: bytes) -> List[Finding]:
    findings: List[Finding] = []
    if text and "-----BEGIN " in text:
        certs: List[Tuple[CertInfo, int]] = []
        for label, der, line in asn1.iter_pem_blocks(text):
            try:
                if label in ("CERTIFICATE", "TRUSTED CERTIFICATE"):
                    certs.append((asn1.parse_certificate(der), line))
                else:
                    findings.extend(_parse_block(label, der, display, line))
            except (DERError, IndexError, ValueError):
                continue  # unsupported or corrupt block: skip, never crash
        # A chain file (fullchain.pem) holds the issuers too: judge them directly.
        by_subject: Dict[str, CertInfo] = {c.subject_cn: c for c, _ in certs if c.subject_cn}
        for cert, line in certs:
            issuer = None if cert.self_signed else by_subject.get(cert.issuer_cn)
            findings.extend(_cert_findings(cert, display, line, issuer))
        findings.sort(key=lambda f: f.line)
        findings = _collapse_trust_bundle(findings, display)
    if text:
        index = LineIndex(text)
        for m in SSH_PUB_RE.finditer(text):
            try:
                key = asn1.parse_ssh_public_blob(base64.b64decode(m.group(2)))
            except (DERError, ValueError):
                continue
            if key.algorithm != asn1.SSH_KEY_TYPES.get(m.group(1), m.group(1)):
                continue  # the blob disagrees with the type in front of it: not a real key
            findings.extend(_key_finding(key, display, index.line(m.start()), False))
    elif raw and path.suffix.lower() in DER_EXTENSIONS and raw[:1] == b"\x30":
        try:
            findings.extend(_cert_findings(asn1.parse_certificate(raw), display, 0))
        except (DERError, IndexError, ValueError):
            pass
    return findings

