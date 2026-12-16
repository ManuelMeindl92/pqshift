"""Recommendation profiles.

The default profile follows NIST (FIPS 203/204/205) and recommends X25519MLKEM768 for
TLS 1.3. The ``bsi`` profile follows the German BSI (TR-02102): post-quantum key
exchange only as a hybrid with a classical scheme, and in TLS 1.3 the NIST-curve hybrid
groups SecP384r1MLKEM1024 and SecP256r1MLKEM768 from RFC 10024, with X25519MLKEM768
allowed in addition. A profile changes what pqshift recommends, never what it finds:
rule ids, severities and fingerprints stay the same, so baselines keep working.
"""
from __future__ import annotations

from typing import Dict, Tuple

from .models import ScanResult
from .rules import KEM_FIX

PROFILES = ("default", "bsi")
PROFILE_NAMES = {"default": "NIST", "bsi": "BSI TR-02102"}

BSI_TR_02102 = "https://www.bsi.bund.de/dok/TR-02102"
RFC_10024 = "https://www.rfc-editor.org/rfc/rfc10024"

BSI_HYBRID = ("ML-KEM-768/1024 in hybrid with ECDH; in TLS 1.3 SecP384r1MLKEM1024 or "
              "SecP256r1MLKEM768 (RFC 10024), X25519MLKEM768 also allowed")
BSI_KEM_FIX = (
    "Move key establishment to ML-KEM-768 or ML-KEM-1024 (FIPS 203), combined with a "
    "classical scheme (hybrid), as BSI TR-02102 requires. In TLS 1.3 use "
    "SecP384r1MLKEM1024 or SecP256r1MLKEM768 (RFC 10024); X25519MLKEM768 is also allowed."
)

# rule id -> (replacement, remediation); None keeps the default text
BSI: Dict[str, Tuple[str | None, str | None]] = {
    "PQS102": ("ML-KEM-768 or ML-KEM-1024 in hybrid with ECDH (+ AES-256-GCM)", None),
    "PQS301": (BSI_HYBRID, None),
    "PQS302": (BSI_HYBRID, None),
    "PQS621": ("TLS 1.3 with SecP384r1MLKEM1024 or SecP256r1MLKEM768",
               "Allow only TLS 1.2 and 1.3, as BSI TR-02102-2 requires; prefer TLS 1.3, "
               "which supports the hybrid post-quantum groups."),
    "PQS622": ("SecP384r1MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768:P-384:P-256",
               "Enable SecP384r1MLKEM1024 and SecP256r1MLKEM768 (RFC 10024), which BSI "
               "TR-02102-2 will recommend; X25519MLKEM768 is also allowed. Supported by "
               "OpenSSL 3.5+. In closed environments without browsers, TR-02102-2 also lists "
               "the Brainpool curves for TLS 1.3 (RFC 8734) as classical groups; browsers do "
               "not support them."),
}


def apply(result: ScanResult, profile: str) -> None:
    """Rewrite the recommendations of every finding for the chosen profile."""
    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile!r} (choose from {', '.join(PROFILES)})")
    result.profile = profile
    if profile == "default":
        return
    for f in result.findings:
        if f.rule_id == "PQS624" and "SecP" not in f.algorithm:
            # X25519MLKEM768 alone is allowed, but not what TR-02102-2 will recommend
            f.message += (" BSI TR-02102-2 will recommend SecP384r1MLKEM1024 or "
                          "SecP256r1MLKEM768; X25519MLKEM768 is allowed in addition.")
            f.replacement = "Also enable SecP384r1MLKEM1024 and SecP256r1MLKEM768 (RFC 10024)"
            f.references = [*f.references, BSI_TR_02102, RFC_10024]
            continue
        replacement, remediation = BSI.get(f.rule_id, (None, None))
        changed = False
        if replacement and f.replacement:
            f.replacement, changed = replacement, True
        if remediation:
            f.remediation, changed = remediation, True
        elif KEM_FIX in f.remediation:
            f.remediation, changed = f.remediation.replace(KEM_FIX, BSI_KEM_FIX), True
        if changed:
            f.references = [r for r in f.references if r not in (BSI_TR_02102, RFC_10024)]
            f.references += [BSI_TR_02102] + ([RFC_10024] if "RFC 10024" in
                                               f.replacement + f.remediation else [])
