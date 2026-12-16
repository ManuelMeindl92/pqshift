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
    "https://github.com/TrustedRootProgram/Program-Requirements/blob/main/Announcements.md",
    "https://blogs.windows.com/msedgedev/2026/12/04/"
    "post-quantum-certificate-changes-coming-to-microsoft-edge/",
]
P256_WHY = ("Chrome and Edge reject TLS certificate chains that contain a CA with a P-256 key "
            "from 15 March 2027, and Windows stops trusting public P-256 roots on "
            "23 February 2027. This applies to CAs that chain to a public root; private, "
            "locally trusted CAs are not affected by the browser change.")
# Public roots with a P-256 key (SHA-256 of the certificate), from the Chrome Root Store,
# Mozilla's CA bundle and Microsoft's Trusted Root Program in CCADB, December 2026.
PUBLIC_P256_ROOTS = {
    "18ce6cfe7bf14e60b2e347b8dfe868cb31d02ebb3ada271569f50343b46db3a4": "Amazon Root CA 3",
    "b085d70b964f191a73e4af0d54ae7a0e07aafdaf9b71dd0862138ab7325a24a2":
        "GlobalSign ECC Root CA - R4",
    "bec94911c2955676db6c0a550986d76e3ba005667c442c9762b4fbb773de228c":
        "GlobalSign ECC Root CA - R4 (second encoding, Microsoft only)",
    "beb00b30839b9bc32c32e4447905950641f26421b15ed089198b518ae2ea1b99": "e-Szigno Root CA 2017",
    "945bbc825ea554f489d1fd51a73ddf2ea624ac7019a05205225c22a78ccfa8b4":
        "Trustwave Global ECC P256 Certification Authority (Microsoft only)",
}
REPLACEMENT = "ML-DSA-65 certificate (or composite ML-DSA + ECDSA during transition)"


def is_key_candidate(path: Path) -> bool:
    return path.suffix.lower() in KEY_EXTENSIONS or path.name in KEY_FILENAMES


def _key_threat(key: KeyInfo) -> Threat:
    return Threat.NONE if key.quantum_safe else Threat.SHOR


def _p256_findings(cert: CertInfo, display: str, line: int, meta: dict,
                   issuer: Optional[CertInfo]) -> List[Finding]:
    """Chrome/Edge/Windows distrust of P-256 CA keys. Leaf keys are not affected."""
    if cert.not_after and cert.not_after < P256_DISTRUST:
        return []  # expires before the cutoff anyway
    name = cert.subject_cn or "unnamed"
    # Self-signed P-256 roots are reported only when they are public. In a repository or on
    # a server a self-signed certificate is almost always a private CA, which the browser
    # change does not affect.
    if cert.self_signed:
        if cert.sha256 not in PUBLIC_P256_ROOTS:
            return []
        return [make_finding(
            "PQS605", display, line=line, algorithm="ECDSA P-256 (public root)",
            primitive=Primitive.CERTIFICATE, threat=Threat.CLASSICAL,
            message=(f"Public root '{PUBLIC_P256_ROOTS[cert.sha256]}' has an ECDSA P-256 key. "
                     + P256_WHY),
            replacement="Chain to a root with a P-384 or RSA key", references=P256_REFS,
            **meta)]
    if cert.ca and cert.key.curve == "P-256":
        return [make_finding(
            "PQS605", display, line=line, algorithm="ECDSA P-256 (CA key)",
            primitive=Primitive.CERTIFICATE, threat=Threat.CLASSICAL,
            message=f"CA certificate '{name}' has an ECDSA P-256 key. " + P256_WHY,
            replacement="CA with a P-384 or RSA-3072+ key", references=P256_REFS, **meta)]
    # The issuer is not in this file, but the size of its ECDSA signature shows its curve.
    if issuer is None and cert.issuer_curve == "P-256":
        kind = "CA certificate" if cert.ca else "Certificate"
        return [make_finding(
            "PQS606", display, line=line, algorithm="issued by a P-256 CA",
            primitive=Primitive.CERTIFICATE, threat=Threat.CLASSICAL,
            message=(f"{kind} '{name}' was signed by '{cert.issuer_cn or 'unknown'}', and the "
                     "signature shows that this CA has an ECDSA P-256 key. Check whether it "
                     "chains to a public root. " + P256_WHY),
            replacement="Certificate from a CA with a P-384 or RSA key",
            references=P256_REFS, confidence="medium", **meta)]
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


def note_leaf_expiry(findings: List[Finding], leaf: CertInfo) -> None:
    """A P-256 intermediate means different things for the server certificate under it:
    valid past the cutoff, it has to be replaced now; expiring before, the renewal has to
    come from another CA."""
    if leaf.ca or not leaf.not_after:
        return
    name, day = leaf.subject_cn or "unnamed", leaf.not_after.date().isoformat()
    if leaf.not_after < P256_DISTRUST:
        note = (f" The server certificate '{name}' expires on {day}, before the cutoff: make "
                "sure its renewal comes from a CA with a P-384 or RSA key.")
    else:
        note = (f" The server certificate '{name}' is valid until {day}, past the cutoff: "
                "replace it before 15 March 2027.")
    for f in findings:
        if f.rule_id == "PQS605" and f.algorithm == "ECDSA P-256 (CA key)":
            f.message += note
            f.details["leaf_not_after"] = day


def issuers(certs: List[CertInfo]) -> List[Optional[CertInfo]]:
    """The issuer of each certificate if it is in the same chain (fullchain.pem, or what
    a server sends): then the issuer is judged directly."""
    by_subject: Dict[str, CertInfo] = {c.subject_cn: c for c in certs if c.subject_cn}
    return [None if c.self_signed else by_subject.get(c.issuer_cn) for c in certs]


def _collapse_trust_bundle(findings: List[Finding], display: str) -> List[Finding]:
    """A file with many certificates and no private key is a CA trust store
    (certifi, ca-certificates). Report it once instead of once per root."""
    certs = [f for f in findings if f.rule_id.startswith("PQS60")]
    roots = {f.line for f in certs}
    if len(roots) < TRUST_BUNDLE_MIN or any(f.rule_id == "PQS611" for f in findings):
        return findings
    vulnerable = len({f.line for f in certs if f.rule_id in ("PQS601", "PQS602")})
    p256 = len({f.line for f in certs if f.rule_id == "PQS605"})
    distrust = (f" {p256} of them are public P-256 roots, which Windows distrusts from "
                "23 February 2027 and Chrome and Edge from 15 March 2027." if p256 else "")
    algs = sorted({f.algorithm for f in certs if f.rule_id in ("PQS601", "PQS602")})
    summary = make_finding(
        "PQS601", display, line=1, algorithm="CA trust bundle",
        primitive=Primitive.CERTIFICATE, threat=Threat.SHOR, severity=Severity.LOW,
        message=(f"Trust store with {len(roots)} certificates, {vulnerable} using "
                 f"quantum-vulnerable keys ({', '.join(algs[:6])}). Update it from your OS or "
                 "certifi once PQC roots are published; no action needed in code." + distrust),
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
        chain_findings: List[Finding] = []
        for (cert, line), issuer in zip(certs, issuers([c for c, _ in certs]), strict=True):
            chain_findings.extend(_cert_findings(cert, display, line, issuer))
        if certs:
            note_leaf_expiry(chain_findings, certs[0][0])
        findings.extend(chain_findings)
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

