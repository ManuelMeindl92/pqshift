"""CycloneDX 1.6 Cryptography Bill of Materials (CBOM).

CBOM is the format regulators and large enterprises are standardising on for
crypto inventories; producing it makes pqshift output usable in Dependency-Track
and other CycloneDX tooling without conversion.
"""

from __future__ import annotations

import json
import re
import uuid
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Dict, List

from ..models import Finding, Primitive, ScanResult, Threat
from ..urls import HOMEPAGE

CDX_PRIMITIVES = {
    Primitive.PKE: "pke",
    Primitive.SIGNATURE: "signature",
    Primitive.KEY_AGREE: "key-agree",
    Primitive.KEM: "kem",
    Primitive.HASH: "hash",
    Primitive.BLOCK_CIPHER: "block-cipher",
    Primitive.STREAM_CIPHER: "stream-cipher",
    Primitive.MAC: "mac",
}
PQ_LEVEL = [
    (re.compile(r"ML-KEM-?512|ML-DSA-?44", re.I), 1),
    (re.compile(r"ML-KEM-?768|ML-DSA-?65", re.I), 3),
    (re.compile(r"ML-KEM-?1024|ML-DSA-?87", re.I), 5),
    (re.compile(r"SLH-DSA|ML-KEM|ML-DSA", re.I), 1),
    (re.compile(r"AES-128", re.I), 1),
]


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-") or "unknown"


def _nist_level(f: Finding) -> int:
    if f.threat in (Threat.SHOR, Threat.CLASSICAL):
        return 0
    for rx, lvl in PQ_LEVEL:
        if rx.search(f.algorithm) or rx.search(f.snippet):
            return lvl
    return 0


def _occurrence(f: Finding) -> Dict:
    occ: Dict = {"location": f.file}
    if f.line:
        occ["line"] = f.line
    if f.snippet:
        occ["additionalContext"] = f.snippet[:200]
    return occ


def _algorithm_component(f: Finding) -> Dict:
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"crypto/algorithm/{_slug(f.algorithm)}/{f.primitive.value}",
        "name": f.algorithm,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": CDX_PRIMITIVES.get(f.primitive, "other"),
                "executionEnvironment": "software-plain-ram",
                "certificationLevel": ["none"],
                "nistQuantumSecurityLevel": _nist_level(f),
            },
        },
        "evidence": {"occurrences": []},
        "properties": [
            {"name": "pqshift:threat", "value": f.threat.value},
            {"name": "pqshift:priority", "value": str(f.priority)},
            {"name": "pqshift:replacement", "value": f.replacement or "n/a"},
        ],
    }


def _certificate_component(f: Finding) -> Dict:
    d = f.details
    props = {
        "subjectName": d.get("subject", ""),
        "issuerName": d.get("issuer", ""),
        "certificateFormat": "X.509",
        "signatureAlgorithmRef": f"crypto/algorithm/{_slug(d.get('signature_algorithm', ''))}",
        "subjectPublicKeyRef": f"crypto/key/{_slug(d.get('key', ''))}",
    }
    if d.get("not_after"):
        props["notValidAfter"] = d["not_after"]
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"crypto/certificate/{_slug(f.file)}/{f.line}",
        "name": d.get("subject") or f.file,
        "cryptoProperties": {"assetType": "certificate", "certificateProperties": props},
        "evidence": {"occurrences": [_occurrence(f)]},
        "properties": [{"name": "pqshift:key", "value": d.get("key", "")}],
    }


def _key_component(f: Finding) -> Dict:
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"crypto/key/{_slug(f.file)}/{f.line}",
        "name": f.algorithm,
        "cryptoProperties": {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": {
                "type": "private-key" if f.rule_id == "PQS611" else "public-key",
                "algorithmRef": f"crypto/algorithm/{_slug(f.algorithm)}",
            },
        },
        "evidence": {"occurrences": [_occurrence(f)]},
    }


def _protocol_component(f: Finding) -> Dict:
    kind = "ssh" if f.rule_id.startswith("PQS63") else "tls"
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"crypto/protocol/{kind}/{_slug(f.file)}/{f.line}",
        "name": f"{kind.upper()} configuration ({f.algorithm})",
        "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": kind}},
        "evidence": {"occurrences": [_occurrence(f)]},
        "properties": [{"name": "pqshift:finding", "value": f.title}],
    }


def _library_component(f: Finding) -> Dict:
    d = f.details
    return {
        "type": "library",
        "bom-ref": f"pkg/{d.get('ecosystem', 'generic')}/{_slug(d.get('library', f.algorithm))}",
        "name": d.get("library", f.algorithm),
        "evidence": {"occurrences": [_occurrence(f)]},
        "properties": [
            {"name": "pqshift:ecosystem", "value": d.get("ecosystem", "")},
            {"name": "pqshift:pqc-support", "value": d.get("pqc_support", "")},
        ],
    }


def build(result: ScanResult) -> Dict:
    algorithms: OrderedDict[str, Dict] = OrderedDict()
    others: List[Dict] = []
    for f in result.sorted_findings():
        if f.rule_id.startswith("PQS60"):
            if f.rule_id in ("PQS601", "PQS602"):
                others.append(_certificate_component(f))
        elif f.rule_id == "PQS612" or (f.rule_id == "PQS611" and "encrypted" in f.algorithm):
            others.append(_key_component(f))
        elif f.rule_id.startswith(("PQS62", "PQS63")):
            others.append(_protocol_component(f))
        elif f.rule_id.startswith("PQS70"):
            others.append(_library_component(f))
        elif f.rule_id != "PQS611":
            comp = algorithms.get(f"{f.algorithm}/{f.primitive.value}")
            if comp is None:
                comp = algorithms[f"{f.algorithm}/{f.primitive.value}"] = _algorithm_component(f)
            comp["evidence"]["occurrences"].append(_occurrence(f))
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "tools": {"components": [{
                "type": "application", "name": "pqshift", "version": result.tool_version,
                "externalReferences": [{"type": "website", "url": HOMEPAGE}],
            }]},
            "properties": [
                {"name": "pqshift:readiness-score", "value": str(result.readiness_score())},
            ],
        },
        "components": list(algorithms.values()) + others,
    }


def render(result: ScanResult) -> str:
    return json.dumps(build(result), indent=2) + "\n"
