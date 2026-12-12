"""Dependency manifests: build a crypto-library inventory for the CBOM."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Tuple

from ..models import Finding, Primitive, Severity, Threat
from . import make_finding

# (library, ecosystem, pqc_support, legacy)
LIBRARIES: List[Tuple[str, str, str, bool]] = [
    # python
    ("cryptography", "pypi", "ML-KEM/ML-DSA via OpenSSL 3.5 (recent versions)", False),
    ("pycryptodome", "pypi", "none", False),
    ("pycryptodomex", "pypi", "none", False),
    ("pycrypto", "pypi", "none (unmaintained since 2013)", True),
    ("rsa", "pypi", "none", False),
    ("ecdsa", "pypi", "none", False),
    ("pyopenssl", "pypi", "via OpenSSL", False),
    ("pynacl", "pypi", "none", False),
    ("paramiko", "pypi", "none", False),
    ("pyjwt", "pypi", "none", False),
    ("python-jose", "pypi", "none", False),
    ("liboqs-python", "pypi", "full (Open Quantum Safe)", False),
    ("oqs", "pypi", "full (Open Quantum Safe)", False),
    # npm
    ("node-forge", "npm", "none", False),
    ("jsrsasign", "npm", "none", False),
    ("elliptic", "npm", "none", False),
    ("crypto-js", "npm", "none (discontinued)", True),
    ("jsonwebtoken", "npm", "none", False),
    ("jose", "npm", "none yet", False),
    ("tweetnacl", "npm", "none", False),
    ("@noble/curves", "npm", "none", False),
    ("@noble/post-quantum", "npm", "full (ML-KEM, ML-DSA, SLH-DSA)", False),
    ("node-rsa", "npm", "none", False),
    # go
    ("golang.org/x/crypto", "go", "partial (Go 1.24 crypto/mlkem in stdlib)", False),
    ("github.com/cloudflare/circl", "go", "full (ML-KEM, ML-DSA, hybrids)", False),
    ("github.com/golang-jwt/jwt", "go", "none", False),
    # rust
    ("rsa", "cargo", "none", False),
    ("ring", "cargo", "none", False),
    ("rustls", "cargo", "hybrid X25519MLKEM768 (0.23+)", False),
    ("openssl", "cargo", "via OpenSSL 3.5", False),
    ("ed25519-dalek", "cargo", "none", False),
    ("x25519-dalek", "cargo", "none", False),
    ("p256", "cargo", "none", False),
    ("ml-kem", "cargo", "full", False),
    ("ml-dsa", "cargo", "full", False),
    ("pqcrypto", "cargo", "full", False),
    ("oqs", "cargo", "full (Open Quantum Safe)", False),
    # java
    ("org.bouncycastle", "maven", "full (BC 1.79+: ML-KEM, ML-DSA, SLH-DSA)", False),
    ("bcprov", "maven", "full (BC 1.79+)", False),
    ("io.jsonwebtoken", "maven", "none", False),
    ("com.nimbusds", "maven", "none yet", False),
]

MANIFESTS: Dict[str, str] = {
    "pyproject.toml": "pypi", "setup.py": "pypi", "setup.cfg": "pypi", "Pipfile": "pypi",
    "package.json": "npm", "go.mod": "go", "Cargo.toml": "cargo", "pom.xml": "maven",
    "build.gradle": "maven", "build.gradle.kts": "maven",
}


def ecosystem(path: Path) -> str:
    if path.name.startswith("requirements") and path.suffix in (".txt", ".in"):
        return "pypi"
    return MANIFESTS.get(path.name, "")


def is_manifest(path: Path) -> bool:
    return bool(ecosystem(path))


def scan_deps(path: Path, display: str, text: str) -> List[Finding]:
    eco_of_file = ecosystem(path)
    if not text or not eco_of_file:
        return []
    findings: List[Finding] = []
    seen = set()
    lines = text.splitlines()
    for lib, eco, pqc, legacy in LIBRARIES:
        if eco != eco_of_file:
            continue
        # Very short names like "rsa" must be an exact token in a dependency position.
        rx = re.compile(r"(?:^|[\s\"'=/<>:\[,])" + re.escape(lib) + r"(?=[\s\"'=<>~^!\[\]:;,@]|$)",
                        re.IGNORECASE)
        for n, line in enumerate(lines, start=1):
            if rx.search(line) and lib not in seen:
                seen.add(lib)
                safe = pqc.startswith(("full", "hybrid", "partial", "ML-KEM"))
                findings.append(make_finding(
                    "PQS702" if legacy else "PQS701", display, line=n,
                    snippet=line.strip()[:200], algorithm=lib,
                    primitive=Primitive.LIBRARY,
                    threat=Threat.NONE if safe else (Threat.CLASSICAL if legacy else Threat.SHOR),
                    severity=Severity.MEDIUM if legacy else Severity.INFO,
                    message=f"Crypto library '{lib}' ({eco}). PQC support: {pqc}.",
                    library=lib, ecosystem=eco, pqc_support=pqc))
                break
    return findings
