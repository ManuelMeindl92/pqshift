"""Live TLS endpoint check using only the standard library.

Inspects the negotiated protocol and the server certificate. Detecting
whether the server *offers* hybrid PQ key exchange needs a ClientHello with
X25519MLKEM768, which Python's ssl module cannot send yet; that is on the
roadmap (see docs/ROADMAP.md).
"""

from __future__ import annotations

import socket
import ssl
from typing import List, Tuple

from .. import asn1
from ..models import Finding, Primitive, Threat
from . import make_finding
from .keys import _cert_findings


def parse_target(target: str) -> Tuple[str, int]:
    target = target.split("://", 1)[-1].split("/", 1)[0]
    if target.count(":") == 1:
        host, port = target.split(":")
        return host, int(port)
    return target, 443


def scan_tls(target: str, timeout: float = 8.0) -> List[Finding]:
    host, port = parse_target(target)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we inventory, we do not authenticate
    display = f"{host}:{port}"
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
            version = tls.version() or ""
            cipher = (tls.cipher() or ("", "", 0))[0]
    findings: List[Finding] = []
    if der:
        findings += _cert_findings(asn1.parse_certificate(der), display, 0)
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
    for f in findings:
        f.details.setdefault("tls_version", version)
        f.details.setdefault("cipher", cipher)
    return findings
