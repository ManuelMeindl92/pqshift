"""Live TLS endpoint check using only the standard library.

Inspects the negotiated protocol, the certificate chain the server sends (the whole
chain on Python 3.13+, the server certificate before), and which hybrid post-quantum
key-exchange groups the server accepts (see tlsprobe.py).
"""

from __future__ import annotations

import socket
import ssl
from typing import List, Optional, Tuple

from .. import asn1, tlsprobe
from ..asn1 import DERError
from ..models import Finding, Primitive, Threat
from . import make_finding
from .keys import _cert_findings, issuers


def parse_target(target: str) -> Tuple[str, int]:
    target = target.split("://", 1)[-1].split("/", 1)[0]
    if target.count(":") == 1:
        host, port = target.split(":")
        return host, int(port)
    return target, 443


def _handshake(host: str, port: int, timeout: float) -> Tuple[List[bytes], str, str]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we inventory, we do not authenticate
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            chain: List[bytes] = []
            get_chain = getattr(tls, "get_unverified_chain", None)  # Python 3.13+
            if get_chain is not None:
                chain = [bytes(c) for c in (get_chain() or [])]
            if not chain:
                der = tls.getpeercert(binary_form=True)
                chain = [der] if der else []
            return chain, tls.version() or "", (tls.cipher() or ("", "", 0))[0]


def _chain_findings(chain: List[bytes], display: str) -> List[Finding]:
    certs = []
    for der in chain:
        try:
            certs.append(asn1.parse_certificate(der))
        except (DERError, IndexError, ValueError):
            continue
    findings: List[Finding] = []
    for pos, (cert, issuer) in enumerate(zip(certs, issuers(certs), strict=True)):
        for f in _cert_findings(cert, display, 0, issuer):
            f.snippet = f"chain[{pos}] {cert.subject_cn or 'unnamed'}"
            findings.append(f)
    return findings


def _group_findings(display: str, version: str, offered: Optional[dict]) -> List[Finding]:
    if version and version != "TLSv1.3":
        return [make_finding(
            "PQS622", display, algorithm=f"{version} (no TLS 1.3)",
            primitive=Primitive.KEY_AGREE, threat=Threat.SHOR, snippet=version,
            message=(f"Server negotiated {version}. Hybrid post-quantum key exchange needs "
                     "TLS 1.3, so recorded sessions can be decrypted later."),
            replacement="TLS 1.3 + X25519MLKEM768")]
    if offered is None:
        return []  # the probe could not tell: say nothing rather than guess
    yes = [g for g, ok in offered.items() if ok]
    no = [g for g, ok in offered.items() if not ok]
    if not yes:
        return [make_finding(
            "PQS622", display, algorithm="TLS 1.3 without ML-KEM",
            primitive=Primitive.KEY_AGREE, threat=Threat.SHOR, snippet="TLS 1.3",
            message=("Server supports TLS 1.3 but accepts none of " + ", ".join(no)
                     + ". Recorded sessions can be decrypted later (harvest-now-decrypt-later)."),
            replacement="TLS 1.3 + X25519MLKEM768", groups_rejected=", ".join(no))]
    return [make_finding(
        "PQS624", display, algorithm=", ".join(yes),
        primitive=Primitive.KEY_AGREE, threat=Threat.NONE, snippet="TLS 1.3",
        message=("Server accepts " + ", ".join(yes) + " for hybrid post-quantum key exchange"
                 + (f" (not {', '.join(no)})." if no else ".")),
        groups_accepted=", ".join(yes), groups_rejected=", ".join(no))]


def scan_tls(target: str, timeout: float = 8.0) -> List[Finding]:
    host, port = parse_target(target)
    display = f"{host}:{port}"
    chain, version, cipher = _handshake(host, port, timeout)
    findings = _chain_findings(chain, display)
    if version in ("TLSv1", "TLSv1.1", "SSLv3"):
        findings.append(make_finding(
            "PQS621", display, algorithm=version, primitive=Primitive.PROTOCOL,
            threat=Threat.CLASSICAL, message=f"Server negotiated {version}.",
            snippet=f"{version} {cipher}"))
    if version != "TLSv1.3" and cipher and "ECDHE" not in cipher and "DHE" not in cipher:
        findings.append(make_finding(
            "PQS622", display, algorithm="RSA key transport", primitive=Primitive.KEY_AGREE,
            threat=Threat.SHOR, message=f"Static RSA key exchange negotiated ({cipher}).",
            snippet=f"{version} {cipher}", replacement="TLS 1.3 + X25519MLKEM768"))
    else:
        offered = tlsprobe.offered_groups(host, port, timeout) if version == "TLSv1.3" else None
        findings += _group_findings(display, version, offered)
    for f in findings:
        f.details.setdefault("tls_version", version)
        f.details.setdefault("cipher", cipher)
    return findings
