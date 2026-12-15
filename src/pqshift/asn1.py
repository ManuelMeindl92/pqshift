"""A deliberately tiny DER reader: just enough to inventory X.509 certificates,
SPKI/PKCS#8 keys and OpenSSH keys without any third-party dependency.

It never trusts lengths blindly and raises ``DERError`` on malformed input.
"""

from __future__ import annotations

import base64
import hashlib
import re
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, Iterator, List, Optional, Tuple


class DERError(ValueError):
    pass


OIDS: Dict[str, str] = {
    # public key algorithms
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10040.4.1": "DSA",
    "1.2.840.113549.1.3.1": "DH",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    # PQC (NIST CSOR)
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    # curves
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
    "1.3.132.0.10": "secp256k1",
    "1.2.840.10045.3.1.1": "P-192",
    "1.3.132.0.33": "P-224",
    # signature algorithms
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.2.840.10040.4.3": "dsa-with-SHA1",
    "2.16.840.1.101.3.4.3.2": "dsa-with-SHA256",
    # name attributes
    "2.5.4.3": "CN",
    "2.5.4.10": "O",
}
for _n in range(20, 32):  # SLH-DSA parameter sets
    OIDS[f"2.16.840.1.101.3.4.3.{_n}"] = "SLH-DSA"

PQC_ALGORITHMS = {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-DSA-44", "ML-DSA-65",
                  "ML-DSA-87", "SLH-DSA"}


@dataclass
class TLV:
    tag: int
    start: int  # offset of the value
    end: int  # offset after the value
    data: bytes

    @property
    def value(self) -> bytes:
        return self.data[self.start:self.end]

    @property
    def constructed(self) -> bool:
        return bool(self.tag & 0x20)

    def children(self) -> List[TLV]:
        return list(iter_tlvs(self.data, self.start, self.end))


def read_tlv(data: bytes, pos: int, limit: Optional[int] = None) -> TLV:
    limit = len(data) if limit is None else limit
    if pos + 2 > limit:
        raise DERError("truncated TLV header")
    tag = data[pos]
    if tag & 0x1F == 0x1F:
        raise DERError("high-tag-number form not supported")
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or pos + n > limit:
            raise DERError("bad length")
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    if pos + length > limit:
        raise DERError("value exceeds container")
    return TLV(tag, pos, pos + length, data)


def iter_tlvs(data: bytes, pos: int, end: int) -> Iterator[TLV]:
    while pos < end:
        tlv = read_tlv(data, pos, end)
        yield tlv
        pos = tlv.end


def decode_oid(raw: bytes) -> str:
    if not raw:
        raise DERError("empty OID")
    parts: List[int] = []
    first = raw[0]
    parts.extend([min(first // 40, 2), first - 40 * min(first // 40, 2)])
    acc = 0
    for b in raw[1:]:
        acc = (acc << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(acc)
            acc = 0
    return ".".join(str(p) for p in parts)


def oid_name(oid: str) -> str:
    return OIDS.get(oid, oid)


def _parse_time(tlv: TLV) -> Optional[datetime]:
    text = tlv.value.decode("ascii", "replace").rstrip("Z")
    try:
        if tlv.tag == 0x17:  # UTCTime
            fmt = "%y%m%d%H%M%S" if len(text) == 12 else "%y%m%d%H%M"
        else:  # GeneralizedTime
            fmt = "%Y%m%d%H%M%S"
            text = text.split(".")[0]
        return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


@dataclass
class KeyInfo:
    algorithm: str  # RSA, EC, Ed25519, ML-DSA-65, ...
    bits: int = 0
    curve: str = ""

    @property
    def label(self) -> str:
        if self.algorithm.startswith("RSA") and self.bits:
            return f"{self.algorithm}-{self.bits}"
        if self.curve:
            return f"ECDSA {self.curve}"
        return self.algorithm

    @property
    def quantum_safe(self) -> bool:
        return self.algorithm in PQC_ALGORITHMS


@dataclass
class CertInfo:
    subject_cn: str = ""
    issuer_cn: str = ""
    not_before: Optional[datetime] = None
    not_after: Optional[datetime] = None
    signature_algorithm: str = ""
    key: KeyInfo = field(default_factory=lambda: KeyInfo("unknown"))
    is_ca: Optional[bool] = None  # basicConstraints cA; None if the extension is absent
    issuer_curve: str = ""  # curve of the signing key, read from the ECDSA signature size
    sha256: str = ""  # fingerprint of the DER certificate, lowercase hex

    @property
    def self_signed(self) -> bool:
        return bool(self.subject_cn) and self.subject_cn == self.issuer_cn

    @property
    def ca(self) -> bool:
        """A CA certificate: basicConstraints says so, or an old root without it."""
        return bool(self.is_ca) or (self.is_ca is None and self.self_signed)


def parse_alg_id(tlv: TLV) -> Tuple[str, Optional[TLV]]:
    kids = tlv.children()
    if not kids or kids[0].tag != 0x06:
        raise DERError("AlgorithmIdentifier without OID")
    return decode_oid(kids[0].value), (kids[1] if len(kids) > 1 else None)


def _rsa_bits(rsa_pub_seq: bytes) -> int:
    seq = read_tlv(rsa_pub_seq, 0)
    modulus = seq.children()[0].value
    return int.from_bytes(modulus, "big").bit_length()


def parse_spki(tlv: TLV) -> KeyInfo:
    alg_tlv, bitstr = tlv.children()[:2]
    oid, params = parse_alg_id(alg_tlv)
    name = oid_name(oid)
    info = KeyInfo(name)
    key_bytes = bitstr.value[1:]  # skip unused-bits byte
    if name in ("RSA", "RSA-PSS"):
        info.bits = _rsa_bits(key_bytes)
    elif name == "EC" and params is not None and params.tag == 0x06:
        info.curve = oid_name(decode_oid(params.value))
        info.bits = {"P-256": 256, "P-384": 384, "P-521": 521, "secp256k1": 256}.get(info.curve, 0)
    elif name in ("Ed25519", "X25519"):
        info.bits = 256
    return info


def _name_cn(tlv: TLV) -> str:
    for rdn in tlv.children():
        for atv in rdn.children():
            kids = atv.children()
            if len(kids) == 2 and kids[0].tag == 0x06 and decode_oid(kids[0].value) == "2.5.4.3":
                return kids[1].value.decode("utf-8", "replace")
    return ""


def parse_certificate(der: bytes) -> CertInfo:
    cert = read_tlv(der, 0)
    parts = cert.children()
    tbs, sig_alg = parts[:2]
    fields = tbs.children()
    if fields and fields[0].tag == 0xA0:  # explicit version
        fields = fields[1:]
    # serial, signature, issuer, validity, subject, spki
    if len(fields) < 6:
        raise DERError("short TBSCertificate")
    info = CertInfo()
    info.issuer_cn = _name_cn(fields[2])
    validity = fields[3].children()
    if len(validity) == 2:
        info.not_before = _parse_time(validity[0])
        info.not_after = _parse_time(validity[1])
    info.subject_cn = _name_cn(fields[4])
    info.key = parse_spki(fields[5])
    info.signature_algorithm = oid_name(parse_alg_id(sig_alg)[0])
    for extra in fields[6:]:
        if extra.tag == 0xA3:  # [3] extensions
            info.is_ca = _basic_constraints_ca(extra)
    if info.signature_algorithm.startswith("ecdsa") and len(parts) > 2:
        info.issuer_curve = _ecdsa_signer_curve(parts[2])
    info.sha256 = hashlib.sha256(der[:cert.end]).hexdigest()
    return info


def _ecdsa_signer_curve(bit_string: TLV) -> str:
    """ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }. r and s are smaller than the
    curve order, so their size shows the signer's curve: a P-384 signature with both
    values below 2^256 has a chance of about 2^-256. Unknown or malformed: ""."""
    try:
        if bit_string.tag != 0x03 or bit_string.value[:1] != b"\x00":
            return ""
        r, s = read_tlv(bit_string.value, 1).children()[:2]
    except (DERError, ValueError):
        return ""
    size = max(len(r.value.lstrip(b"\x00")), len(s.value.lstrip(b"\x00")))
    for curve, limit in (("P-256", 32), ("P-384", 48), ("P-521", 66)):
        if size <= limit:
            return curve
    return ""


BASIC_CONSTRAINTS = "2.5.29.19"


def _basic_constraints_ca(extensions: TLV) -> Optional[bool]:
    wrapped = extensions.children()
    if not wrapped:
        return None
    for ext in wrapped[0].children():
        kids = ext.children()
        if not kids or kids[0].tag != 0x06 or decode_oid(kids[0].value) != BASIC_CONSTRAINTS:
            continue
        if kids[-1].tag != 0x04:
            return None
        inner = read_tlv(kids[-1].value, 0).children()
        # BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLen INTEGER OPTIONAL }
        return bool(inner) and inner[0].tag == 0x01 and inner[0].value[:1] not in (b"", b"\x00")
    return None


def parse_pkcs8(der: bytes) -> KeyInfo:
    seq = read_tlv(der, 0)
    kids = seq.children()
    oid, params = parse_alg_id(kids[1])
    name = oid_name(oid)
    info = KeyInfo(name)
    if name in ("RSA", "RSA-PSS"):
        inner = read_tlv(kids[2].value, 0).children()
        info.bits = int.from_bytes(inner[1].value, "big").bit_length()
    elif name == "EC" and params is not None and params.tag == 0x06:
        info.curve = oid_name(decode_oid(params.value))
    return info


def parse_rsa_private(der: bytes) -> KeyInfo:
    kids = read_tlv(der, 0).children()
    return KeyInfo("RSA", bits=int.from_bytes(kids[1].value, "big").bit_length())


def parse_ec_private(der: bytes) -> KeyInfo:
    info = KeyInfo("EC")
    for kid in read_tlv(der, 0).children():
        if kid.tag == 0xA0:
            inner = kid.children()
            if inner and inner[0].tag == 0x06:
                info.curve = oid_name(decode_oid(inner[0].value))
    return info


def _ssh_string(buf: bytes, pos: int) -> Tuple[bytes, int]:
    if pos + 4 > len(buf):
        raise DERError("truncated ssh string")
    (n,) = struct.unpack(">I", buf[pos:pos + 4])
    if pos + 4 + n > len(buf):
        raise DERError("truncated ssh string")
    return buf[pos + 4:pos + 4 + n], pos + 4 + n


SSH_KEY_TYPES = {
    "ssh-rsa": "RSA",
    "ssh-dss": "DSA",
    "ssh-ed25519": "Ed25519",
    "ecdsa-sha2-nistp256": "EC",
    "ecdsa-sha2-nistp384": "EC",
    "ecdsa-sha2-nistp521": "EC",
    "sk-ssh-ed25519@openssh.com": "Ed25519",
    "sk-ecdsa-sha2-nistp256@openssh.com": "EC",
}


def parse_ssh_public_blob(blob: bytes) -> KeyInfo:
    ktype, pos = _ssh_string(blob, 0)
    kt = ktype.decode("ascii", "replace")
    if not re.fullmatch(r"[a-z0-9][a-z0-9@.+-]{2,63}", kt):
        raise DERError("not an SSH key type")  # zero-filled or corrupt blob
    info = KeyInfo(SSH_KEY_TYPES.get(kt, kt))
    if kt == "ssh-rsa":
        _e, pos = _ssh_string(blob, pos)
        n, _ = _ssh_string(blob, pos)
        info.bits = int.from_bytes(n, "big").bit_length()
    elif kt.startswith("ecdsa-sha2-") or kt.startswith("sk-ecdsa"):
        info.curve = {"nistp256": "P-256", "nistp384": "P-384", "nistp521": "P-521"}.get(
            kt.split("-")[-1].split("@")[0], ""
        )
    return info


def parse_openssh_private(raw: bytes) -> KeyInfo:
    magic = b"openssh-key-v1\x00"
    if not raw.startswith(magic):
        raise DERError("not an openssh-key-v1 blob")
    pos = len(magic)
    _cipher, pos = _ssh_string(raw, pos)
    _kdf, pos = _ssh_string(raw, pos)
    _kdfopts, pos = _ssh_string(raw, pos)
    pos += 4  # number of keys
    pub, _ = _ssh_string(raw, pos)
    return parse_ssh_public_blob(pub)


PEM_BEGIN_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]{1,64})-----")
PEM_END_RE = re.compile(r"-----END ([A-Z0-9 ]{1,64})-----")
MAX_PEM_BLOCKS = 5000


def iter_pem_blocks(text: str) -> Iterator[Tuple[str, bytes, int]]:
    """Yield (label, der_bytes, line_number) for each PEM block in ``text``.

    Linear time: BEGIN and END markers are indexed once, and each BEGIN is paired
    with the next END of the same label (a lazy ``BEGIN(.*?)END`` regex is
    quadratic when markers are unbalanced).
    """
    from bisect import bisect_right

    from .textutil import LineIndex

    ends: Dict[str, List[Tuple[int, int]]] = {}
    for m in PEM_END_RE.finditer(text):
        ends.setdefault(m.group(1), []).append((m.start(), m.end()))
    if not ends:
        return
    index = LineIndex(text)
    begins = list(PEM_BEGIN_RE.finditer(text))
    pos, emitted = 0, 0
    for k, m in enumerate(begins):
        if m.start() < pos:
            continue  # inside the previous block
        next_begin = begins[k + 1].start() if k + 1 < len(begins) else len(text)
        label = m.group(1)
        candidates = ends.get(label)
        if not candidates:
            continue
        i = bisect_right(candidates, (m.end(), -1))
        if i == len(candidates):
            continue
        end_start, end_end = candidates[i]
        if end_start > next_begin:
            continue  # unterminated block: never swallow the next one
        pos = end_end
        body = "".join(
            ln for ln in text[m.end():end_start].splitlines() if ":" not in ln  # skip headers
        )
        try:
            der = base64.b64decode(body, validate=False)
        except (ValueError, TypeError):
            continue
        yield label, der, index.line(m.start())
        emitted += 1
        if emitted >= MAX_PEM_BLOCKS:
            return
