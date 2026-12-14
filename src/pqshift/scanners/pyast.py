"""Structural analysis of Python files with the stdlib ``ast`` module.

The pattern rules work on text. For Python we can do better without adding a
dependency:

* imports and aliases are resolved, so ``from Crypto.PublicKey import RSA as R``
  followed by ``R.generate(2048)`` is found, and a local variable that happens
  to be called ``rsa`` is not mistaken for the library;
* matches inside docstrings and comments are dropped;
* ``hashlib.new("md5", usedforsecurity=False)`` is understood as non-security use.

If a file does not parse (Python 2, templates), the caller keeps the pattern
results unchanged.
"""

from __future__ import annotations

import ast
import io
import tokenize
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

# Fully qualified call or attribute -> rule id. Keys ending in "." are prefixes
# that match any attribute below them (used for cipher-mode constants).
_HAZMAT = "cryptography.hazmat.primitives."
_ASYM = _HAZMAT + "asymmetric."
_CIPH = _HAZMAT + "ciphers."
_DECREPIT = "cryptography.hazmat.decrepit.ciphers.algorithms."

CALLS: Dict[str, str] = {
    # pyca/cryptography
    _ASYM + "rsa.generate_private_key": "PQS101",
    _ASYM + "rsa.RSAPrivateNumbers": "PQS101",
    _ASYM + "padding.OAEP": "PQS102",
    _ASYM + "padding.PSS": "PQS103",
    _ASYM + "ec.generate_private_key": "PQS201",
    _ASYM + "ec.derive_private_key": "PQS201",
    _ASYM + "ec.ECDSA": "PQS201",
    _ASYM + "ec.ECDH": "PQS301",
    _ASYM + "ed25519.Ed25519PrivateKey.generate": "PQS202",
    _ASYM + "ed25519.Ed25519PrivateKey.from_private_bytes": "PQS202",
    _ASYM + "ed448.Ed448PrivateKey.generate": "PQS202",
    _ASYM + "x25519.X25519PrivateKey.generate": "PQS301",
    _ASYM + "x25519.X25519PrivateKey.from_private_bytes": "PQS301",
    _ASYM + "x448.X448PrivateKey.generate": "PQS301",
    _ASYM + "dh.generate_parameters": "PQS302",
    _ASYM + "dh.DHParameterNumbers": "PQS302",
    _ASYM + "dsa.generate_private_key": "PQS203",
    _ASYM + "dsa.generate_parameters": "PQS203",
    _HAZMAT + "hashes.MD5": "PQS401",
    _HAZMAT + "hashes.SHA1": "PQS402",
    _CIPH + "algorithms.TripleDES": "PQS403",
    _CIPH + "algorithms.ARC4": "PQS403",
    _CIPH + "algorithms.Blowfish": "PQS403",
    _DECREPIT + "TripleDES": "PQS403",
    _DECREPIT + "ARC4": "PQS403",
    _DECREPIT + "Blowfish": "PQS403",
    _CIPH + "modes.ECB": "PQS404",
    # stdlib
    "hashlib.md5": "PQS401",
    "hashlib.sha1": "PQS402",
    # python-rsa, ecdsa, PyNaCl, paramiko
    "rsa.newkeys": "PQS101",
    "rsa.encrypt": "PQS102",
    "rsa.sign": "PQS103",
    "ecdsa.SigningKey.generate": "PQS201",
    "nacl.public.PrivateKey.generate": "PQS301",
    "nacl.public.Box": "PQS301",
    "nacl.signing.SigningKey.generate": "PQS202",
    "paramiko.RSAKey.generate": "PQS101",
    "paramiko.rsakey.RSAKey.generate": "PQS101",
    "paramiko.ECDSAKey.generate": "PQS201",
    "paramiko.ecdsakey.ECDSAKey.generate": "PQS201",
    "paramiko.DSSKey.generate": "PQS203",
    "paramiko.dsskey.DSSKey.generate": "PQS203",
}
# PyCryptodome ships under two package names.
for _pkg in ("Crypto", "Cryptodome"):
    CALLS.update({
        f"{_pkg}.PublicKey.RSA.generate": "PQS101",
        f"{_pkg}.Cipher.PKCS1_OAEP.new": "PQS102",
        f"{_pkg}.Cipher.PKCS1_v1_5.new": "PQS102",
        f"{_pkg}.Signature.pkcs1_15.new": "PQS103",
        f"{_pkg}.Signature.pss.new": "PQS103",
        f"{_pkg}.Signature.PKCS1_v1_5.new": "PQS103",
        f"{_pkg}.Signature.DSS.new": "PQS201",
        f"{_pkg}.PublicKey.ECC.generate": "PQS201",
        f"{_pkg}.PublicKey.DSA.generate": "PQS203",
        f"{_pkg}.Signature.eddsa.new": "PQS202",
        f"{_pkg}.Hash.MD5.new": "PQS401",
        f"{_pkg}.Hash.SHA1.new": "PQS402",
        f"{_pkg}.Cipher.DES.new": "PQS403",
        f"{_pkg}.Cipher.DES3.new": "PQS403",
        f"{_pkg}.Cipher.ARC4.new": "PQS403",
        f"{_pkg}.Cipher.Blowfish.new": "PQS403",
    })

ATTRS: Dict[str, str] = {}
for _pkg in ("Crypto", "Cryptodome"):
    for _c in ("AES", "DES", "DES3", "Blowfish", "CAST", "ARC2"):
        ATTRS[f"{_pkg}.Cipher.{_c}.MODE_ECB"] = "PQS404"

HASHLIB_NEW = {"md5": "PQS401", "sha1": "PQS402", "sha-1": "PQS402"}
HASH_RULES = {"PQS401", "PQS402"}

# Larger files are almost always generated; their AST would need hundreds of MB.
MAX_AST_CHARS = 500_000

# Cheap prefilter: skip parsing files that import none of these.
ROOTS = ("hashlib", "cryptography", "crypto", "paramiko", "nacl", "rsa", "ecdsa")


@dataclass
class PyFacts:
    """What the AST pass learned about one file."""

    hits: List[Tuple[int, int, str]] = field(default_factory=list)  # line, col, rule
    string_only_lines: Set[int] = field(default_factory=set)  # docstrings etc.
    comment_cols: Dict[int, int] = field(default_factory=dict)  # line -> comment start
    non_security_lines: Set[int] = field(default_factory=set)


def _aliases(tree: ast.AST) -> Dict[str, str]:
    names: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    names[a.asname] = a.name
                else:
                    root = a.name.split(".")[0]
                    names[root] = root
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for a in node.names:
                if a.name != "*":
                    names[a.asname or a.name] = f"{node.module}.{a.name}"
    return names


def _qualname(node: ast.AST, names: Dict[str, str]) -> Optional[str]:
    parts: List[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name) or node.id not in names:
        return None
    parts.append(names[node.id])
    return ".".join(reversed(parts))


def _usedforsecurity_false(call: ast.Call) -> bool:
    for k in call.keywords:
        if k.arg == "usedforsecurity":
            return isinstance(k.value, ast.Constant) and k.value.value is False
        if k.arg is None:  # **{"usedforsecurity": False}, e.g. for old-Python compatibility
            if any(isinstance(n, ast.Constant) and n.value == "usedforsecurity"
                   for n in ast.walk(k.value)):
                return True
    return False


def _comments(text: str) -> Dict[int, int]:
    cols: Dict[int, int] = {}
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT:
                cols[tok.start[0]] = tok.start[1]
    except (tokenize.TokenError, IndentationError, SyntaxError):
        pass
    return cols


def analyse(text: str, lowered: str, need_comments: bool = True) -> Optional[PyFacts]:
    """Return facts about a Python file, or None if it cannot be parsed."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    facts = PyFacts()
    for node in ast.walk(tree):
        if (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)):
            facts.string_only_lines.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
    if need_comments:
        facts.comment_cols = _comments(text)
    if not any(r in lowered for r in ROOTS):
        return facts
    names = _aliases(tree)
    if not names:
        return facts
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            q = _qualname(node.func, names)
            if q is None:
                continue
            rule = CALLS.get(q)
            if q == "hashlib.new" and node.args and isinstance(node.args[0], ast.Constant):
                rule = HASHLIB_NEW.get(str(node.args[0].value).lower())
            if rule in HASH_RULES and _usedforsecurity_false(node):
                facts.non_security_lines.add(node.lineno)
                continue
            if rule:
                facts.hits.append((node.lineno, node.col_offset + 1, rule))
        elif isinstance(node, ast.Attribute):
            q = _qualname(node, names)
            if q and q in ATTRS:
                facts.hits.append((node.lineno, node.col_offset + 1, ATTRS[q]))
    return facts
