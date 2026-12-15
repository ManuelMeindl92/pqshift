"""Rule catalog for source-code scanning.

Every rule is data, not code, so contributors can add detections for new
languages or libraries without touching the scanner. See CONTRIBUTING.md.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, List, Pattern, Tuple

from .models import Primitive, Severity, Threat

PY = frozenset({".py", ".pyi"})
JAVA = frozenset({".java", ".kt", ".kts", ".scala", ".groovy"})
GO = frozenset({".go"})
JS = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"})
C = frozenset({".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".m", ".mm"})
CS = frozenset({".cs", ".vb", ".fs"})
RUST = frozenset({".rs"})
PHP = frozenset({".php"})
RUBY = frozenset({".rb"})
SWIFT = frozenset({".swift"})
CODE = PY | JAVA | GO | JS | C | CS | RUST | PHP | RUBY | SWIFT
CONFIG = frozenset(
    {".yaml", ".yml", ".json", ".toml", ".ini", ".conf", ".cfg", ".properties", ".env", ".xml"}
)
ANY = CODE | CONFIG

NIST_IR_8547 = "https://csrc.nist.gov/pubs/ir/8547/ipd"
FIPS_203 = "https://csrc.nist.gov/pubs/fips/203/final"
FIPS_204 = "https://csrc.nist.gov/pubs/fips/204/final"
FIPS_205 = "https://csrc.nist.gov/pubs/fips/205/final"
SP_800_131A = "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final"

KEM_FIX = (
    "Move key establishment to ML-KEM (FIPS 203), ideally as a hybrid with the "
    "classical scheme (e.g. X25519MLKEM768 in TLS 1.3) during the transition."
)
SIG_FIX = (
    "Plan migration of signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for "
    "long-lived roots/firmware. Make the algorithm configurable (crypto-agility) "
    "so it can be swapped without a code rewrite."
)
HASH_FIX = "Replace with SHA-256/SHA-384, SHA-3, or BLAKE2/3."
CIPHER_FIX = "Replace with AES-256-GCM or ChaCha20-Poly1305."


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    algorithm: str
    primitive: Primitive
    threat: Threat
    severity: Severity
    extensions: FrozenSet[str]
    patterns: Tuple[str, ...]
    remediation: str
    replacement: str = ""
    references: Tuple[str, ...] = ()
    flags: int = 0
    # Lower-case substrings at least one of which must occur in a file for any
    # pattern to match. A cheap `in` test that lets most files skip the regex.
    hints: Tuple[str, ...] = ()
    compiled: Tuple[Pattern[str], ...] = field(default=(), compare=False, repr=False)
    combined: Pattern[str] = field(default=re.compile("(?!)"), compare=False, repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "compiled", tuple(re.compile(p, self.flags) for p in self.patterns)
        )
        # One alternation per rule, run over the whole file: ~50x faster than
        # testing every pattern on every line from Python.
        object.__setattr__(
            self, "combined", re.compile("|".join(f"(?:{p})" for p in self.patterns), self.flags)
        )

    def may_match(self, lowered_text: str) -> bool:
        return not self.hints or any(h in lowered_text for h in self.hints)

    @property
    def message(self) -> str:
        if self.threat == Threat.SHOR:
            return (
                f"{self.algorithm} is broken by Shor's algorithm on a cryptographically "
                "relevant quantum computer."
            )
        if self.threat == Threat.GROVER:
            return f"{self.algorithm} loses half its security margin against Grover's algorithm."
        if self.threat == Threat.CLASSICAL:
            return f"{self.algorithm} is already insecure today, independent of quantum computing."
        return f"{self.algorithm} is a NIST-standardised post-quantum algorithm. Good."


def _r(**kw) -> Rule:
    kw.setdefault("flags", 0)
    kw["patterns"] = tuple(kw["patterns"])
    kw["references"] = tuple(kw.get("references", ()))
    kw["hints"] = tuple(kw.get("hints", ()))
    return Rule(**kw)


ICASE = re.IGNORECASE
# Function and class definitions named md5/sha1 are not uses.
_NOT_DEF = r"(?<!def )(?<!class )(?<!func )(?<!function )(?<!fn )"

RULES: List[Rule] = [
    # ------------------------------------------------------------------ RSA
    _r(
        id="PQS101",
        hints=["rsa.", "rsa_", '"rsa', "'rsa", "rsacrypto", "rsaprivatekey", "keytype_rsa",
               "keytypersa", "pkey::rsa", "pkey_rsa", "evp_rsa", "rsa::", "rsakey", "rsa_gen",
               "rsakeypairgenerator", "rsa_keygen", '\"rsa', "makersakey"],
        title="RSA key generation",
        algorithm="RSA",
        primitive=Primitive.PKE,
        threat=Threat.SHOR,
        severity=Severity.HIGH,
        extensions=CODE,
        patterns=[
            r"\brsa\.generate_private_key\s*\(",  # python cryptography
            r"\bRSA\.generate\s*\(",  # pycryptodome
            r"KeyPairGenerator\.getInstance\(\s*\"RSA",  # Java
            r"\brsa\.GenerateKey\s*\(",  # Go
            r"generateKeyPair(?:Sync)?\(\s*['\"]rsa(?:-pss)?['\"]",  # Node
            r"\bpki\.rsa\.generateKeyPair\b",  # node-forge
            r"\bRSA_generate_key(?:_ex)?\s*\(",  # OpenSSL
            r"EVP_PKEY_CTX_new_id\(\s*EVP_PKEY_RSA\b",
            r"EVP_RSA_gen\s*\(",
            r"\bRSA\.Create\s*\(|\bnew\s+RSACryptoServiceProvider\b",  # .NET
            r"\bRsaPrivateKey::new\s*\(",  # Rust rsa crate
            r"OPENSSL_KEYTYPE_RSA\b",  # PHP
            r"OpenSSL::PKey::RSA\.(?:new|generate)\b",  # Ruby
            r"kSecAttrKeyTypeRSA\b",  # Apple
            r"(?:KeyFactory|KeyPairGenerator)\.getInstance\(\s*\"RSA",  # Java
            r"\bnew\s+RSA(?:KeyPair|Key)Generator\s*\(",  # BouncyCastle / Nimbus
            r"EVP_PKEY_CTX_set_rsa_keygen_bits\s*\(|EVP_PKEY_CTX_new_from_name\([^,]*,\s*\"RSA",
            r"\bmbedtls_rsa_gen_key\s*\(|\bwc_MakeRsaKey\s*\(",  # mbedTLS / wolfSSL
            r"\bRsa(?:Private|Public)Key::(?:new|from_\w+)\s*\(",  # Rust rsa crate
            r"\bRsa::(?:generate|private_key_from_\w+|public_key_from_\w+)\s*\(",  # Rust openssl
            r"\bRsaKeyPair::(?:from_pkcs8|from_der|generate\w*)\s*\(",  # Rust ring
            r"\bRSA::createKey\s*\(",  # PHP phpseclib
        ],
        remediation=KEM_FIX + " " + SIG_FIX,
        replacement="ML-KEM-768 (encryption/key transport) or ML-DSA-65 (signatures)",
        references=[NIST_IR_8547, FIPS_203, FIPS_204],
    ),
    _r(
        id="PQS102",
        hints=["oaep", "pkcs1_", "pkcs1v15", "publicencrypt", "privatedecrypt", '"rsa',
               "rsa_public", "rsa_private", "rsaencryption", "openssl_public_encrypt",
               "public_encrypt", "private_decrypt"],
        title="RSA encryption / key transport (harvest-now-decrypt-later)",
        algorithm="RSA",
        primitive=Primitive.PKE,
        threat=Threat.SHOR,
        severity=Severity.CRITICAL,
        extensions=CODE,
        patterns=[
            r"\bpadding\.OAEP\s*\(",
            r"\bPKCS1_OAEP\.new\s*\(|\bPKCS1_v1_5\.new\s*\(",
            r"Cipher\.getInstance\(\s*\"RSA",
            r"\brsa\.Encrypt(?:OAEP|PKCS1v15)\s*\(",
            r"\bpublicEncrypt\s*\(|\bprivateDecrypt\s*\(",
            r"['\"]RSA-OAEP(?:-256)?['\"]",
            r"\bRSA_public_encrypt\s*\(|\bRSA_private_decrypt\s*\(",
            r"\.Encrypt\([^)]*RSAEncryptionPadding",
            r"\bopenssl_public_encrypt\s*\(",
            r"\bOaep::new\b|\bPkcs1v15Encrypt\b",
            r"\bpublic_encrypt\s*\(|\bprivate_decrypt\s*\(",  # Ruby OpenSSL::PKey::RSA
            r"\.rsaEncryption(?:OAEP\w*|PKCS1|Raw)\b|\bkSecKeyAlgorithmRSAEncryption\w*",  # Apple
        ],
        remediation=(
            "Data encrypted today with RSA can be recorded and decrypted later "
            "('harvest now, decrypt later'). " + KEM_FIX
        ),
        replacement="ML-KEM-768 (+ AES-256-GCM) or hybrid X25519MLKEM768",
        references=[NIST_IR_8547, FIPS_203],
    ),
    _r(
        id="PQS103",
        hints=["pss", "pkcs1", "withrsa", "rsa-sha", "rsassa", "rsasignature", "rsa_sign",
               "rsa_verify", "rsa_pkcs1", "rsa_pss", "rsa.sign", "rsa.verify", "rsassasigner",
               "rsassaverifier", "rsadigestsigner", "openssl_sign", "openssl_verify",
               "pkcs1v15::", "pss::", "rsasignature"],
        title="RSA signatures",
        algorithm="RSA",
        primitive=Primitive.SIGNATURE,
        threat=Threat.SHOR,
        severity=Severity.HIGH,
        extensions=CODE,
        patterns=[
            r"\bpadding\.PSS\s*\(|\bpadding\.PKCS1v15\s*\(",
            r"\bpss\.new\s*\(|\bpkcs1_15\.new\s*\(",
            r"Signature\.getInstance\(\s*\"\w*with(?:RSA|RSAandMGF1)",
            r"\brsa\.(?:SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS)\s*\(",
            r"['\"](?:RSA-SHA\d+|RSASSA-PKCS1-v1_5|RSA-PSS|sha\d+WithRSAEncryption)['\"]",
            r"RSASignaturePadding\.",
            r"\bRSA_sign\s*\(|\bRSA_verify\s*\(",
            r"\bRSA_PKCS1_SHA\d+\b|\bRSA_PSS_SHA\d+\b",  # ring / rustls
            r"\bnew\s+(?:RSASSASigner|RSASSAVerifier|RSADigestSigner|PSSSigner)\s*\(",  # Java
            r"\b(?:pkcs1v15|pss)::(?:Signing|Verifying)Key\b",  # Rust rsa crate
            r"\bopenssl_(?:sign|verify)\s*\(",  # PHP (RSA or EC key)
            r"\.rsaSignature\w+\b|\bkSecKeyAlgorithmRSASignature\w*",  # Apple
        ],
        remediation=SIG_FIX,
        replacement="ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205)",
        references=[NIST_IR_8547, FIPS_204, FIPS_205],
    ),
    _r(
        id="PQS104",
        hints=["rs256", "rs384", "rs512", "ps256", "ps384", "ps512", "es256", "es384", "es512",
               "securityalgorithms.rsa", "securityalgorithms.ecdsa"],
        title="RSA / ECDSA based JWT or token signing",
        algorithm="RSA/ECDSA (JWT)",
        primitive=Primitive.SIGNATURE,
        threat=Threat.SHOR,
        severity=Severity.MEDIUM,
        extensions=ANY,
        patterns=[r"""['"](?:RS|PS|ES)(?:256|384|512)['"]""",
                  # alg: RS256, signing_alg = ES256, algorithms: [PS256]
                  r"\b\w*alg(?:orithm)?s?\s*[:=]\s*\[?\s*(?:RS|PS|ES)(?:256|384|512)\b",
                  # JJWT / Nimbus / Rust jsonwebtoken enums; Go golang-jwt; .NET IdentityModel
                  r"\b(?:SignatureAlgorithm|JWSAlgorithm|Algorithm|SIG)\s*(?:\.|::)\s*"
                  r"(?:RS|PS|ES)(?:256|384|512)\b",
                  r"\bSigningMethod(?:RS|PS|ES)(?:256|384|512)\b",
                  r"\bSecurityAlgorithms\.(?:Rsa|Ecdsa)\w+"],
        remediation=(
            "Short-lived tokens are lower risk, but the signing keys must be "
            "migrated before CRQCs exist. Track the IETF JOSE/COSE ML-DSA drafts and "
            "keep the 'alg' configurable."
        ),
        replacement="ML-DSA (JOSE/COSE drafts) once supported by your JWT library",
        references=[NIST_IR_8547, FIPS_204],
    ),
    # ------------------------------------------------------------ ECC (sign)
    _r(
        id="PQS201",
        hints=["ec.generate_private_key", "ec.ecdsa", "ecc.generate", "dss.new", '"ec"', "'ec'",
               "ecdsa", "elliptic.p", "ec_key_new", "keytypeec", "pkey::ec", "evp_pkey_ec",
               "ecgenparameterspec", "keytype_ec", "p256.", "p384.", "p521.", "ecp_gen_key",
               "ecc_make_key", "eckeypairgenerator", "eckeygenerator", "evp_ec_gen"],
        title="ECDSA / elliptic-curve keys",
        algorithm="ECDSA",
        primitive=Primitive.SIGNATURE,
        threat=Threat.SHOR,
        severity=Severity.HIGH,
        extensions=CODE,
        patterns=[
            r"\bec\.generate_private_key\s*\(|\bec\.ECDSA\s*\(",
            r"\bECC\.generate\s*\(|\bDSS\.new\s*\(",
            r"KeyPairGenerator\.getInstance\(\s*\"(?:EC|ECDSA)\"",
            r"Signature\.getInstance\(\s*\"\w*withECDSA",
            r"\becdsa\.(?:GenerateKey|Sign|SignASN1|Verify|VerifyASN1)\s*\(",
            r"\belliptic\.P(?:224|256|384|521)\s*\(",
            r"generateKeyPair(?:Sync)?\(\s*['\"]ec['\"]",
            r"['\"]ECDSA['\"]",
            r"\bEC_KEY_new_by_curve_name\s*\(|\bECDSA_do_sign\s*\(|\bECDSA_sign\s*\(",
            r"\bECDsa\.Create\s*\(|\bECDsaCng\b",
            r"\b(?:p256|p384|k256)::ecdsa\b|\bECDSA_P(?:256|384)_SHA\d+",
            r"kSecAttrKeyTypeEC(?:SECPrimeRandom)?\b",
            r"OpenSSL::PKey::EC\b",
            r"(?:KeyFactory|KeyPairGenerator)\.getInstance\(\s*\"EC\"",  # Java
            r"\bnew\s+(?:ECGenParameterSpec|ECDSASigner|ECKeyPairGenerator|ECKeyGenerator)\s*\(",
            r"EVP_PKEY_CTX_new_id\(\s*EVP_PKEY_EC\b|\bEVP_EC_gen\s*\(",  # OpenSSL
            r"\bmbedtls_ecdsa_\w+\s*\(|\bmbedtls_ecp_gen_key\s*\(|\bwc_ecc_make_key\w*\s*\(",
            r"\bOPENSSL_KEYTYPE_EC\b",  # PHP
            r"\bP(?:256|384|521)\.Signing\.",  # Swift CryptoKit
        ],
        remediation=SIG_FIX,
        replacement="ML-DSA-65 (FIPS 204)",
        references=[NIST_IR_8547, FIPS_204],
    ),
    _r(
        id="PQS202",
        hints=["ed25519", "ed448", "nacl.signing", "crypto_sign", "eddsa", "signingkey::generate",
               "curve25519.signing"],
        title="EdDSA (Ed25519 / Ed448) signatures",
        algorithm="EdDSA",
        primitive=Primitive.SIGNATURE,
        threat=Threat.SHOR,
        severity=Severity.HIGH,
        extensions=CODE,
        patterns=[
            r"\bEd25519PrivateKey\b|\bEd448PrivateKey\b",
            r"\bed25519\.(?:GenerateKey|Sign|Verify|NewKeyFromSeed)\s*\(",
            r"generateKeyPair(?:Sync)?\(\s*['\"]ed(?:25519|448)['\"]",
            r"\bed25519_dalek\b|\bSigningKey::generate\b",
            r"\bnacl\.signing\b|crypto_sign_(?:keypair|detached|seed_keypair)\b",  # + sodium_*
            r"EVP_PKEY_ED25519\b",
            r"(?:KeyPairGenerator|Signature)\.getInstance\(\s*\"Ed(?:25519|448|DSA)\"",
            r"\bnew\s+Ed(?:25519|448)Signer\s*\(",  # BouncyCastle
            r"\bCurve25519\.Signing\.|\bEd25519::SigningKey\b",  # Swift CryptoKit, Ruby
        ],
        remediation=SIG_FIX,
        replacement="ML-DSA-44/65 (FIPS 204)",
        references=[NIST_IR_8547, FIPS_204],
    ),
    _r(
        id="PQS203",
        hints=["dsa"],
        title="DSA signatures",
        algorithm="DSA",
        primitive=Primitive.SIGNATURE,
        threat=Threat.SHOR,
        severity=Severity.HIGH,
        extensions=CODE,
        patterns=[
            r"\bdsa\.generate_private_key\s*\(|\bDSA\.generate\s*\(",
            r"KeyPairGenerator\.getInstance\(\s*\"DSA\"",
            r"\bdsa\.(?:GenerateKey|GenerateParameters|Sign)\s*\(",
            r"\bDSA_generate_key\s*\(|\bDSA_new\s*\(",
            r"\bDSA\.Create\s*\(",
            r"generateKeyPair(?:Sync)?\(\s*['\"]dsa['\"]",
        ],
        remediation="DSA is withdrawn (FIPS 186-5). " + SIG_FIX,
        replacement="ML-DSA-65 (FIPS 204)",
        references=[NIST_IR_8547, FIPS_204],
    ),
    # -------------------------------------------------------- Key agreement
    _r(
        id="PQS301",
        hints=["ecdh", "x25519", "x448", "xdh", "curve25519",
               "diffiehellman", "crypto_box", "crypto_kx", "scalarmult", "ephemeralsecret",
               "evp_pkey_x",
               "keyagreement", "mbedtls_ecdh"],
        title="ECDH / X25519 key agreement (harvest-now-decrypt-later)",
        algorithm="ECDH",
        primitive=Primitive.KEY_AGREE,
        threat=Threat.SHOR,
        severity=Severity.CRITICAL,
        extensions=CODE,
        patterns=[
            r"\bec\.ECDH\s*\(|\bX25519PrivateKey\b|\bX448PrivateKey\b",
            r"KeyAgreement\.getInstance\(\s*\"(?:ECDH|X25519|X448|XDH)\"",
            r"\becdh\.(?:P256|P384|P521|X25519)\s*\(",
            r"\bcurve25519\.X25519\s*\(|\bcurve25519\.ScalarMult\s*\(",
            r"\bcreateECDH\s*\(",
            r"['\"]ECDH['\"]|['\"]X25519['\"]",
            r"\bECDH_compute_key\s*\(|EVP_PKEY_X25519\b|EVP_PKEY_X448\b",
            r"\bECDiffieHellman(?:Cng)?\b",
            r"\bx25519_dalek\b|\bEphemeralSecret::random\b|\bagreement::X25519\b",
            r"crypto_box_(?:seed_)?keypair\b|crypto_kx_keypair\b|crypto_scalarmult\b",  # + sodium_*
            r"generateKeyPair(?:Sync)?\(\s*['\"]x(?:25519|448)['\"]",
            r"\b(?:P256|P384|P521|Curve25519)\.KeyAgreement\.",  # Swift CryptoKit
            r"\bmbedtls_ecdh_\w+\s*\(",
        ],
        remediation=KEM_FIX,
        replacement="Hybrid X25519MLKEM768 or ML-KEM-768 (FIPS 203)",
        references=[NIST_IR_8547, FIPS_203],
    ),
    _r(
        id="PQS302",
        hints=["dh.generate_parameters", '"dh"', '"diffiehellman"', "creatediffiehellman",
               "getdiffiehellman", "dh_new", "dh_generate_key", "dh_compute_key",
               "keytype_dh", "pkey::dh", "'dh'"],
        title="Finite-field Diffie-Hellman (harvest-now-decrypt-later)",
        algorithm="DH",
        primitive=Primitive.KEY_AGREE,
        threat=Threat.SHOR,
        severity=Severity.CRITICAL,
        extensions=CODE,
        patterns=[
            r"\bdh\.generate_parameters\s*\(",
            r"KeyAgreement\.getInstance\(\s*\"(?:DH|DiffieHellman)\"",
            r"KeyPairGenerator\.getInstance\(\s*\"(?:DH|DiffieHellman)\"",
            r"\bcreateDiffieHellman(?:Group)?\s*\(|\bgetDiffieHellman\s*\(",
            r"\bDH_new\s*\(|\bDH_generate_key\s*\(|\bDH_compute_key\s*\(",
            r"OPENSSL_KEYTYPE_DH\b",
            r"OpenSSL::PKey::DH\b",  # Ruby
            r"generateKeyPair(?:Sync)?\(\s*['\"]dh['\"]",
        ],
        remediation=KEM_FIX,
        replacement="ML-KEM-768 (FIPS 203) or hybrid X25519MLKEM768",
        references=[NIST_IR_8547, FIPS_203],
    ),
    # ------------------------------------------------- Classically broken
    _r(
        id="PQS401",
        hints=["md5"],
        title="MD5 hash",
        algorithm="MD5",
        primitive=Primitive.HASH,
        threat=Threat.CLASSICAL,
        severity=Severity.HIGH,
        extensions=CODE,
        patterns=[
            r"\bhashlib\.md5\s*\(|\bhashes\.MD5\s*\(|\bMD5\.new\s*\(",
            r"MessageDigest\.getInstance\(\s*\"MD5\"",
            r"\bmd5\.(?:New|Sum)\s*\(",
            r"createHash\(\s*['\"]md5['\"]",
            r"\bMD5_Init\s*\(|" + _NOT_DEF + r"\bMD5\s*\(|EVP_md5\s*\(",
            r"\bMD5\.Create\s*\(|\bMD5CryptoServiceProvider\b",
            _NOT_DEF + r"\bmd5\s*\(|\bDigest::MD5\b|\bInsecure\.MD5\b",
            r"\bMD5\.HashData\s*\(|\bCC_MD5(?:_Init)?\s*\(",  # .NET 5+, CommonCrypto
            r"\bmd5::compute\s*\(|\bMd5::(?:new|digest)\s*\(",  # Rust md5 / md-5
            r"\bhash(?:_file|_init)?\(\s*['\"]md5['\"]",  # PHP
            # Apache Commons Codec, Spring, Guava
            r"\bDigestUtils\.md5(?:Hex|DigestAsHex)?\s*\(|\bHashing\.md5\s*\(",
        ],
        remediation=HASH_FIX + " If used for non-security checksums, use "
        "hashlib.md5(usedforsecurity=False) or suppress with 'pqshift: ignore'.",
        replacement="SHA-256 / SHA-3 / BLAKE2",
        references=[SP_800_131A],
    ),
    _r(
        id="PQS402",
        hints=["sha1", "sha-1"],
        title="SHA-1 hash",
        algorithm="SHA-1",
        primitive=Primitive.HASH,
        threat=Threat.CLASSICAL,
        severity=Severity.MEDIUM,
        extensions=CODE,
        patterns=[
            r"\bhashlib\.sha1\s*\(|\bhashes\.SHA1\s*\(|\bSHA1?\.new\s*\(",
            r"MessageDigest\.getInstance\(\s*\"SHA-?1\"",
            r"\bsha1\.(?:New|Sum)\s*\(",
            r"createHash\(\s*['\"]sha1['\"]",
            r"\bSHA1_Init\s*\(|EVP_sha1\s*\(",
            r"\bSHA1\.Create\s*\(|\bSHA1Managed\b|\bSHA1CryptoServiceProvider\b",
            _NOT_DEF + r"\bsha1\s*\(|\bDigest::SHA1\b|\bInsecure\.SHA1\b",
            # .NET 5+, CommonCrypto, OpenSSL SHA1()
            r"\bSHA1\.HashData\s*\(|\bCC_SHA1(?:_Init)?\s*\(|" + _NOT_DEF + r"\bSHA1\s*\(",
            r"\bSha1::(?:new|digest)\s*\(",  # Rust sha1
            r"\bhash(?:_file|_init)?\(\s*['\"]sha1['\"]",  # PHP
            r"\bDigestUtils\.sha1?(?:Hex)?\s*\(|\bHashing\.sha1\s*\(",  # Commons Codec, Guava
            r"['\"](?:sha1|SHA1)WithRSA(?:Encryption)?['\"]",
        ],
        remediation=HASH_FIX,
        replacement="SHA-256 / SHA-3",
        references=[SP_800_131A],
    ),
    _r(
        id="PQS403",
        hints=['"des"', '"des/', '"desede', "'des", "tripledes", "des.new", "des3.new",
               "des.create", "rc2.create", "rc4", "arc4", "arcfour", "blowfish", "cast5",
               "algorithms.idea", "evp_des", "evp_bf", "'bf", "des-", "kccalgorithm",
               "keygenerator", "secretkeyfactory", "cryptojs."],
        title="DES / 3DES / RC4 / Blowfish cipher",
        algorithm="DES/3DES/RC4",
        primitive=Primitive.BLOCK_CIPHER,
        threat=Threat.CLASSICAL,
        severity=Severity.HIGH,
        extensions=CODE,
        patterns=[
            r"\balgorithms\.(?:TripleDES|ARC4|Blowfish|CAST5|IDEA)\s*\(",
            r"\b(?:DES|DES3|ARC4|Blowfish)\.new\s*\(",
            r"Cipher\.getInstance\(\s*\"(?:DES|DESede|RC4|ARCFOUR|Blowfish)",
            r"\bdes\.New(?:TripleDES)?Cipher\s*\(|\brc4\.NewCipher\s*\(",
            r"createCipher(?:iv)?\(\s*['\"](?:des|des3|des-ede3?|rc4|bf)[-'\"]",
            r"EVP_(?:des|rc4|bf)(?:_\w+)?\s*\(",
            # cipher names as strings: PHP openssl_encrypt, Ruby OpenSSL::Cipher, ...
            r"['\"](?:des-(?:ede3?-)?(?:cbc|cfb|ofb|ecb)|des-ede3?|des3|rc4(?:-\d+)?|"
            r"bf-(?:cbc|ecb|cfb|ofb)|cast5-cbc)['\"]",
            r"(?:KeyGenerator|SecretKeyFactory)\.getInstance\(\s*\"(?:DES|DESede|RC4|ARCFOUR|"
            r"Blowfish|RC2)",
            r"\bkCCAlgorithm(?:DES|3DES|RC4|RC2|Blowfish|CAST)\b",  # CommonCrypto
            r"\bCryptoJS\.(?:DES|TripleDES|RC4|RC4Drop)\b",  # crypto-js
            r"\b(?:TripleDES|DES|RC2)\.Create\s*\(|\bTripleDESCryptoServiceProvider\b",
        ],
        remediation=CIPHER_FIX,
        replacement="AES-256-GCM / ChaCha20-Poly1305",
        references=[SP_800_131A],
    ),
    _r(
        id="PQS404",
        hints=["ecb", '"aes"'],
        title="ECB block-cipher mode",
        algorithm="ECB mode",
        primitive=Primitive.BLOCK_CIPHER,
        threat=Threat.CLASSICAL,
        severity=Severity.MEDIUM,
        extensions=CODE,
        patterns=[
            r"\bmodes\.ECB\s*\(|\bMODE_ECB\b",
            r"Cipher\.getInstance\(\s*\"AES\"\s*\)",  # Java default is ECB
            r"Cipher\.getInstance\(\s*\"\w+/ECB/",
            r"['\"]aes-\d+-ecb['\"]|EVP_aes_\d+_ecb\s*\(",
            r"CipherMode\.ECB\b",
            r"\bkCCOptionECBMode\b",  # CommonCrypto
            r"\bCryptoJS\.mode\.ECB\b",
        ],
        remediation="ECB leaks patterns in the plaintext. Use an AEAD mode (AES-GCM).",
        replacement="AES-256-GCM",
        references=[SP_800_131A],
    ),
    # ------------------------------------------------------------- Grover
    _r(
        id="PQS501",
        hints=["aes128", "aes-128", "aes_128"],
        title="AES-128 (reduced margin under Grover)",
        algorithm="AES-128",
        primitive=Primitive.BLOCK_CIPHER,
        threat=Threat.GROVER,
        severity=Severity.LOW,
        extensions=CODE | CONFIG,
        patterns=[r"['\"]aes-?128(?:-(?:gcm|cbc|ctr|ccm))?['\"]", r"\bEVP_aes_128_\w+\s*\(",
                  r"\bAES_128_GCM\b|\bAes128Gcm\b"],
        remediation="AES-128 is still considered acceptable by NIST, but CNSA 2.0 "
        "and most PQC guidance recommend AES-256 for long-term confidentiality.",
        replacement="AES-256-GCM",
        references=["https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF"],
        flags=ICASE,
    ),
    # --------------------------------------------------------- PQC (good)
    _r(
        id="PQS901",
        hints=["kem", "dsa", "sphincs", "kyber", "dilithium", "falcon", "sntrup", "oqs"],
        title="Post-quantum algorithm in use",
        algorithm="ML-KEM / ML-DSA / SLH-DSA",
        primitive=Primitive.KEM,
        threat=Threat.NONE,
        severity=Severity.INFO,
        extensions=ANY,
        patterns=[
            r"\bML[-_]?KEM(?:[-_]?(?:512|768|1024))?\b",
            r"\bML[-_]?DSA(?:[-_]?(?:44|65|87))?\b",
            r"\bSLH[-_]?DSA\b|\bSPHINCS\+?\b",
            r"\bKyber(?:512|768|1024)?\b|\bDilithium[235]?\b|\bFalcon[-_]?(?:512|1024)\b",
            r"\bX25519(?:MLKEM|Kyber)768\b|\bmlkem768x25519\b|\bsntrup761x25519\b",
            # RFC 10024 hybrid groups on NIST curves (BSI TR-02102-2), X448 variant
            r"\b(?:SecP|secp)(?:256r1(?:MLKEM|mlkem)768|384r1(?:MLKEM|mlkem)1024)\b"
            r"|\bX448MLKEM1024\b",
            r"\bliboqs\b|\boqs\.(?:KeyEncapsulation|Signature)\b",
            # Go standard library: crypto/mlkem (Go 1.24+), crypto/mldsa
            r"\"crypto/ml(?:kem|dsa)\"|\bml(?:kem|dsa)\.[A-Z]\w*",
        ],
        remediation="No action needed. Prefer hybrid modes until your ecosystem is fully PQC.",
        references=[FIPS_203, FIPS_204, FIPS_205],
    ),
]

RULES_BY_ID: Dict[str, Rule] = {r.id: r for r in RULES}

# Non-source rule metadata (emitted by cert/key/config scanners) so that
# `pqshift rules` and SARIF can describe every rule id we can produce.
EXTRA_RULES: Dict[str, Tuple[str, Severity, str]] = {
    "PQS601": ("Certificate with quantum-vulnerable public key", Severity.HIGH, SIG_FIX),
    "PQS602": ("Certificate with weak RSA key (< 2048 bit)", Severity.CRITICAL,
               "Reissue with at least RSA-3072 now; plan ML-DSA."),
    "PQS603": ("Certificate signed with MD5/SHA-1", Severity.CRITICAL,
               "Reissue the certificate with a SHA-256+ signature."),
    "PQS604": ("Certificate expires after the 2030 RSA/ECC deprecation date", Severity.MEDIUM,
               "Long-lived certificates using RSA/ECC must be replaced before 2030-2035."),
    "PQS605": ("CA certificate with an ECDSA P-256 key (browsers reject from 15 March 2027)",
               Severity.HIGH,
               "Get the certificate reissued under a CA whose key is P-384 or RSA-3072+, and "
               "deploy the new chain before 15 March 2027 (23 February 2027 for public roots "
               "on Windows). Private, locally trusted CAs are not affected by the browser "
               "change."),
    "PQS606": ("Certificate issued by a P-256 CA (check whether the CA is public)",
               Severity.MEDIUM,
               "Find out whether the issuing CA chains to a public root. If it does, get a "
               "certificate from a CA with a P-384 or RSA key before 15 March 2027. Private, "
               "locally trusted CAs are not affected."),
    "PQS611": ("Private key committed to the repository", Severity.CRITICAL,
               "Remove the key, rotate it, and purge it from git history."),
    "PQS612": ("Quantum-vulnerable key file", Severity.HIGH, KEM_FIX + " " + SIG_FIX),
    "PQS621": ("Legacy TLS protocol enabled (TLS 1.0/1.1, SSLv3)", Severity.HIGH,
               "Allow only TLS 1.2 and 1.3; prefer TLS 1.3 which supports hybrid PQ key exchange."),
    "PQS622": ("TLS key exchange without post-quantum hybrid group", Severity.HIGH,
               "Enable X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, rustls 0.23+)."),
    "PQS623": ("Weak TLS cipher suite enabled", Severity.HIGH, CIPHER_FIX),
    "PQS624": ("Server offers hybrid post-quantum key exchange", Severity.INFO,
               "No action needed. Clients that support the same group use it automatically."),
    "PQS631": ("SSH key exchange without post-quantum hybrid", Severity.HIGH,
               "Enable mlkem768x25519-sha256 / sntrup761x25519-sha512 (OpenSSH 9.0+)."),
    "PQS632": ("SSH host key / signature uses RSA-SHA1 (ssh-rsa)", Severity.HIGH,
               "Disable ssh-rsa; use ssh-ed25519 today and plan for PQ signatures."),
    "PQS701": ("Crypto library dependency (inventory)", Severity.INFO,
               "Inventory item for your CBOM. Check that the library supports ML-KEM/ML-DSA."),
    "PQS702": ("Unmaintained / legacy crypto library", Severity.MEDIUM,
               "Migrate to a maintained library with PQC support."),
}


def all_rule_ids() -> List[str]:
    return sorted(list(RULES_BY_ID) + list(EXTRA_RULES))


def describe(rule_id: str) -> Tuple[str, Severity, str]:
    if rule_id in RULES_BY_ID:
        r = RULES_BY_ID[rule_id]
        return r.title, r.severity, r.remediation
    return EXTRA_RULES[rule_id]
