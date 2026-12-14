"""TLS and SSH configuration checks (nginx, Apache, HAProxy, OpenSSL, sshd, Go, Node)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Callable, List, Optional, Tuple

from ..models import Finding, Primitive, Threat
from ..rules import CODE
from ..textutil import LineIndex
from . import make_finding

PQ_GROUP_RE = re.compile(r"mlkem|kyber|sntrup|ML-KEM", re.IGNORECASE)
WEAK_CIPHER_RE = re.compile(r"(?<![!\-])\b(RC4|3DES|DES-CBC3|DES|NULL|EXPORT|aNULL|eNULL|MD5)\b")

# Patterns run on single lines of at most MAX_LINE characters. Every repetition is
# either bounded or followed by a token it cannot overlap with, so matching stays
# linear even on hostile input (see tests/test_robustness.py).
MAX_LINE = 4096

LEGACY_TLS_PATTERNS = [
    r"^\s*ssl_protocols\b[^#;]{0,300}?\b(SSLv3|TLSv1|TLSv1\.1)\b(?!\.[23])",  # nginx
    r"^\s*SSLProtocol\b[^#]{0,300}?(?<![-!])\b(SSLv3|TLSv1|TLSv1\.1)\b(?!\.[23])",  # apache
    r"\b(?:Min|Max)?Version\s*:\s*tls\.(VersionSSL30|VersionTLS10|VersionTLS11)\b",  # Go
    r"\bminVersion\s*:\s*['\"](TLSv1|TLSv1\.1)['\"]",  # Node
    r"\bssl\.PROTOCOL_(TLSv1|TLSv1_1|SSLv3|SSLv23)\b",  # Python
    r"\bTLSVersion\.(TLSv1|TLSv1_1)\b",
    r"SSLContext\.getInstance\(\s*\"(TLSv1|TLSv1\.1|SSLv3|SSL)\"",  # Java
    r"\bSslProtocols\.(Tls|Tls11|Ssl3)\b(?!1[23])",  # .NET
    r"^\s*ssl-min-ver\s+(SSLv3|TLSv1\.0|TLSv1\.1)\b",  # haproxy
    # OpenSSL C API
    r"\bSSL_(?:CTX_)?set_min_proto_version\s*\([^,)]{0,200},\s*(SSL3_VERSION|TLS1_VERSION|"
    r"TLS1_1_VERSION)\b",
    r"\b(SSLv3|TLSv1|TLSv1_1)_(?:client_|server_)?method\s*\(",
    # Ruby
    r"\bssl_version\s*=\s*:?['\"]?(SSLv3|TLSv1|TLSv1_1)\b(?!_[23])",
    r"\bmin_version\s*=\s*(?:OpenSSL::SSL::)?:?(SSL3|TLS1|TLS1_1)(?:_VERSION)?\b",
    # PHP streams
    r"\bSTREAM_CRYPTO_METHOD_(SSLv3|TLSv1_0|TLSv1_1)_(?:CLIENT|SERVER)\b",
    # Java / Spring
    r"\bsetEnabledProtocols\s*\([^)]{0,300}?\"(SSLv3|TLSv1|TLSv1\.1)\"",
    r"\benabled-protocols\s*[=:][^#]{0,300}?\b(SSLv3|TLSv1|TLSv1\.1)\b(?!\.[23])",
]
GROUP_LIST_PATTERNS = [
    r"^\s*ssl_ecdh_curve\s+([^;\s][^;]{0,300});",  # nginx
    r"^\s*SSLOpenSSLConfCmd\s+(?:Curves|Groups)\s+(\S.{0,300})",  # apache
    r"^\s*ssl-default-bind-curves\s+(\S.{0,300})",  # haproxy
    r"CurvePreferences\s*:\s*\[\]tls\.CurveID\{([^}]{1,300})\}",  # Go
    r"\becdhCurve\s*:\s*['\"]([^'\"]{1,300})['\"]",  # Node
    r"\bset_ecdh_curve\s*\(\s*['\"]([^'\"]{1,300})['\"]",  # Python ssl
    r"\bSSL_(?:CTX_)?set1_(?:groups|curves)_list\s*\([^,)]{0,200},\s*\"([^\"]{1,300})\"",  # OpenSSL
    r"jdk\.tls\.namedGroups[\"']?\s*[,=:]\s*[\"']?([^\"'\s][^\"']{0,300})",  # Java
]
# Only meaningful in openssl.cnf-style files; too generic for source code.
OPENSSL_CNF_PATTERNS = [r"^\s*(?:Groups|Curves)\s*=\s*(\S.{0,300})"]
CIPHER_LIST_PATTERNS = [
    r"^\s*ssl_ciphers\s+([^;\s][^;]{0,2000});",
    r"^\s*SSLCipherSuite\s+(\S.{0,2000})",
    r"^\s*ssl-default-bind-ciphers\s+(\S.{0,2000})",
]
SSH_KEX_RE = re.compile(r"^\s*KexAlgorithms\s+([^=\s].{0,2000})", re.IGNORECASE)
SSH_HOSTKEY_RE = re.compile(
    r"^\s*(?:HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|"
    r"CASignatureAlgorithms)\s+(\S.{0,2000})", re.IGNORECASE)

_compile = lambda pats: [re.compile(p, re.MULTILINE) for p in pats]  # noqa: E731
LEGACY_TLS = _compile(LEGACY_TLS_PATTERNS)
GROUP_LISTS = _compile(GROUP_LIST_PATTERNS)
CIPHER_LISTS = _compile(CIPHER_LIST_PATTERNS)
CNF_LEGACY = _compile([r"^\s*MinProtocol\s*=\s*(SSLv3|TLSv1|TLSv1\.1)\s*$"])
CNF_GROUPS = _compile(OPENSSL_CNF_PATTERNS)
CNF_CIPHERS = _compile([r"^\s*CipherString\s*=\s*(\S.{0,2000})"])
# Every check above needs one of these tokens. One pass over the whole file in C
# finds the few candidate lines, instead of testing every line from Python.
GATE = re.compile(
    r"ssl_protocols|SSLProtocol|MinProtocol|VersionTLS1[01]|VersionSSL30|minVersion|"
    r"PROTOCOL_(?:TLS|SSL)|TLSVersion\.|SSLContext\.getInstance|SslProtocols\.|ssl-min-ver|"
    r"ssl_ecdh_curve|SSLOpenSSLConfCmd|ssl-default-bind|CurvePreferences|ecdhCurve|"
    r"ssl_ciphers|SSLCipherSuite|CipherString|^[ \t]*(?:Groups|Curves)[ \t]*=|"
    r"set_min_proto_version|(?:SSLv3|TLSv1(?:_1)?)_(?:client_|server_)?method|ssl_version|"
    r"min_version|STREAM_CRYPTO_METHOD_|"
    r"setEnabledProtocols|enabled-protocols|set_ecdh_curve|set1_groups|set1_curves|"
    r"namedGroups|"
    r"(?i:KexAlgorithms|HostKeyAlgorithms|PubkeyAccepted|CASignatureAlgorithms)",
    re.MULTILINE,
)
GATE_LITERALS = (
    "ssl_protocols", "SSLProtocol", "MinProtocol", "VersionTLS1", "VersionSSL30", "minVersion",
    "PROTOCOL_TLS", "PROTOCOL_SSL", "TLSVersion.", "SSLContext.getInstance", "SslProtocols.",
    "ssl-min-ver", "ssl_ecdh_curve", "SSLOpenSSLConfCmd", "ssl-default-bind",
    "CurvePreferences", "ecdhCurve", "ssl_ciphers", "SSLCipherSuite", "CipherString",
    "set_min_proto_version", "SSLv3_", "TLSv1_", "ssl_version", "min_version",
    "STREAM_CRYPTO_METHOD_",
    "setEnabledProtocols", "enabled-protocols", "set_ecdh_curve", "set1_groups", "set1_curves",
    "namedGroups",
)
SSH_LITERALS = ("kexalgorithms", "hostkeyalgorithms", "pubkeyaccepted", "casignaturealgorithms")

Check = Callable[..., Optional[Finding]]


def _legacy_tls(line: str, display: str, n: int, cnf: bool = False) -> Optional[Finding]:
    for rx in LEGACY_TLS + (CNF_LEGACY if cnf else []):
        m = rx.search(line)
        if m:
            return make_finding(
                "PQS621", display, line=n, snippet=line.strip()[:200],
                algorithm=m.group(1), primitive=Primitive.PROTOCOL, threat=Threat.CLASSICAL,
                message=f"Legacy protocol {m.group(1)} is enabled.",
                replacement="TLS 1.3 with X25519MLKEM768")
    return None


def _groups(line: str, display: str, n: int, cnf: bool = False) -> Optional[Finding]:
    for rx in GROUP_LISTS + (CNF_GROUPS if cnf else []):
        m = rx.search(line)
        if m and not PQ_GROUP_RE.search(m.group(1)):
            return make_finding(
                "PQS622", display, line=n, snippet=line.strip()[:200],
                algorithm="ECDHE (" + m.group(1).strip()[:60] + ")",
                primitive=Primitive.KEY_AGREE, threat=Threat.SHOR,
                message=("TLS key-exchange groups are pinned to classical curves only. "
                         "Recorded sessions can be decrypted later (harvest-now-decrypt-later)."),
                replacement="X25519MLKEM768:X25519:P-256")
    return None


def _ciphers(line: str, display: str, n: int, cnf: bool = False) -> Optional[Finding]:
    for rx in CIPHER_LISTS + (CNF_CIPHERS if cnf else []):
        m = rx.search(line)
        if m:
            weak = WEAK_CIPHER_RE.search(m.group(1))
            if weak:
                return make_finding(
                    "PQS623", display, line=n, snippet=line.strip()[:200],
                    algorithm=weak.group(1), primitive=Primitive.PROTOCOL,
                    threat=Threat.CLASSICAL,
                    message=f"Weak cipher component '{weak.group(1)}' is enabled.",
                    replacement="TLS_AES_256_GCM_SHA384 / TLS_CHACHA20_POLY1305_SHA256")
    return None


def _ssh(line: str, display: str, n: int, cnf: bool = False) -> Optional[Finding]:
    m = SSH_KEX_RE.search(line)
    if m and not PQ_GROUP_RE.search(m.group(1)):
        return make_finding(
            "PQS631", display, line=n, snippet=line.strip()[:200],
            algorithm="SSH KEX", primitive=Primitive.KEY_AGREE, threat=Threat.SHOR,
            message="SSH key exchange is restricted to classical algorithms.",
            replacement="mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com")
    m = SSH_HOSTKEY_RE.search(line)
    if m and re.search(r"(?:^|[,\s+])ssh-rsa(?:$|[,\s])", m.group(1)):
        return make_finding(
            "PQS632", display, line=n, snippet=line.strip()[:200],
            algorithm="ssh-rsa", primitive=Primitive.SIGNATURE, threat=Threat.CLASSICAL,
            message="ssh-rsa (RSA with SHA-1) signatures are enabled.",
            replacement="ssh-ed25519 / rsa-sha2-512 now, PQ signatures later")
    return None


CHECKS: Tuple[Check, ...] = (_legacy_tls, _groups, _ciphers)


def scan_config(path: Path, display: str, text: str) -> List[Finding]:
    if not text:
        return []
    name = path.name.lower()
    is_cnf = name.endswith((".cnf", ".conf", ".cfg")) or "openssl" in name
    if not (any(k in text for k in GATE_LITERALS)
            or (is_cnf and ("Groups" in text or "Curves" in text))
            or any(k in text.lower() for k in SSH_LITERALS)):
        return []  # fast path: the vast majority of files
    index = LineIndex(text)
    candidates = sorted({index.line(m.start()) - 1 for m in GATE.finditer(text)})
    if not candidates:
        return []
    is_ssh = (name.startswith(("sshd_config", "ssh_config"))
              or ("/ssh" in display.lower() and path.suffix.lower() not in CODE))
    checks = CHECKS + ((_ssh,) if is_ssh else ())
    findings: List[Finding] = []
    lines = text.split("\n")
    for idx in candidates:
        line, n = lines[idx].rstrip("\r"), idx + 1
        if len(line) > MAX_LINE:
            continue  # minified or generated: no real directive is this long
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#") or "pqshift: ignore" in line:
            continue
        for check in checks:
            f = check(line, display, n, is_cnf)
            if f:
                findings.append(f)
    return findings
