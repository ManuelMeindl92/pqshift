from __future__ import annotations

from collections import OrderedDict
from typing import Callable, Dict, List

from ..models import Finding, ScanResult, Severity, Threat

PRIORITY_LABELS = {
    1: "Now: harvest-now-decrypt-later exposure and already-broken crypto",
    2: "Next: quantum-vulnerable signatures and keys (deadline 2030-2035)",
    3: "Later: reduced security margin (Grover) and hygiene",
    4: "Inventory: libraries and post-quantum algorithms already in use",
}

DEADLINES = [
    ("2026", "EU coordinated PQC roadmap: all Member States start transition, inventory first"),
    ("2027", "Windows drops public P-256 roots (23 Feb); Chrome and Edge reject TLS chains "
             "with a P-256 CA (15 Mar)"),
    ("2030", "EU: high-risk use cases migrated; NIST IR 8547: RSA/ECC-112 deprecated"),
    ("2035", "NIST IR 8547: RSA, ECDSA, EdDSA, DH, ECDH disallowed entirely"),
]


INSPECTION_NOTE = ("pqshift tls reports whoever answers the connection. Behind a "
                   "TLS-inspecting proxy the chain and groups are the proxy's: check the issuer.")


def host_lines(h: dict) -> List[str]:
    """Two or three plain lines per endpoint for `pqshift tls` reports."""
    version, groups = h.get("tls_version") or "unknown TLS version", h.get("hybrid_groups")
    if version != "TLSv1.3":
        kx = f"no hybrid key exchange possible ({version})"
    elif groups is None:
        kx = "hybrid key exchange: could not be checked"
    else:
        word = {True: "yes", False: "no", None: "could not check"}
        kx = "hybrid key exchange: " + ", ".join(f"{g} {word[v]}" for g, v in groups.items())
    lines = [f"{h['host']}  {version}", f"  {kx}"]
    chain = h.get("chain") or []
    if chain:
        names = " <- ".join(f"{c['subject'] or 'unnamed'} ({c['key']})" for c in chain)
        lines.append(f"  chain: {names}; top issued by {chain[-1]['issuer'] or 'unknown'}")
    return lines


def plan(result: ScanResult) -> OrderedDict[int, Dict[str, List[Finding]]]:
    """Group findings by priority, then by algorithm."""
    out: OrderedDict[int, Dict[str, List[Finding]]] = OrderedDict()
    for f in sorted(result.findings, key=lambda f: (f.priority, -f.severity.rank)):
        out.setdefault(f.priority, OrderedDict()).setdefault(f.algorithm, []).append(f)
    return out


def verdict(result: ScanResult) -> str:
    # Library inventory entries (info) say "this library is present", not "this is used
    # insecurely", so they must not decide the verdict.
    vulnerable = [f for f in result.findings
                  if f.threat in (Threat.SHOR, Threat.CLASSICAL) and f.severity != Severity.INFO]
    pqc = [f for f in result.findings
           if f.threat == Threat.NONE and f.rule_id in ("PQS901", "PQS624")]
    if not vulnerable:
        if result.baselined:
            return (f"No new quantum-vulnerable cryptography since the baseline "
                    f"({result.baselined} known finding(s) hidden).")
        return "No quantum-vulnerable cryptography detected."
    if pqc:
        return "Migration in progress: post-quantum algorithms found alongside vulnerable ones."
    return "Not quantum-ready: no post-quantum algorithms found."


def get_reporter(fmt: str) -> Callable[[ScanResult], str]:
    from . import cbom, json_report, markdown, sarif, text

    return {
        "text": text.render,
        "json": json_report.render,
        "sarif": sarif.render,
        "cbom": cbom.render,
        "markdown": markdown.render,
    }[fmt]


FORMATS = ("text", "json", "sarif", "cbom", "markdown")
