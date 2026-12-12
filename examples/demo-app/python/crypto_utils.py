import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


def make_keys():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    signer = ec.generate_private_key(ec.SECP256R1())
    return priv, signer


def wrap_session_key(pub, session_key: bytes) -> bytes:
    # Anyone recording this today can decrypt it once a quantum computer exists.
    return pub.encrypt(session_key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                                 algorithm=hashes.SHA256(), label=None))


def legacy_fingerprint(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def cache_key(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()  # pqshift: ignore (non-security cache key)
