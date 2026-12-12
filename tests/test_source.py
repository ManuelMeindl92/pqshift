from pathlib import Path

import pytest

from pqshift.engine import scan
from pqshift.rules import RULES

CASES = [
    ("a.py", "k = rsa.generate_private_key(65537, 2048)", "PQS101"),
    ("a.py", "ct = pub.encrypt(m, padding.OAEP(mgf=None))", "PQS102"),
    ("a.py", "h = hashlib.md5(b'x')", "PQS401"),
    ("a.py", "k = X25519PrivateKey.generate()", "PQS301"),
    ("A.java", 'KeyAgreement.getInstance("ECDH");', "PQS301"),
    ("A.java", 'Signature.getInstance("SHA256withRSA");', "PQS103"),
    ("A.java", 'Cipher.getInstance("AES");', "PQS404"),
    ("A.kt", 'MessageDigest.getInstance("MD5")', "PQS401"),
    ("m.go", "k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)", "PQS201"),
    ("m.go", "c, _ := des.NewTripleDESCipher(key)", "PQS403"),
    ("m.go", "k, _ := ed25519.GenerateKey(nil)", "PQS202"),
    ("a.ts", "const dh = crypto.createDiffieHellman(2048);", "PQS302"),
    ("a.ts", "crypto.createHash('sha1')", "PQS402"),
    ("a.js", "subtle.generateKey({name: 'RSA-OAEP'}, true, [])", "PQS102"),
    ("a.c", "RSA_generate_key_ex(rsa, 2048, e, NULL);", "PQS101"),
    ("a.cpp", "EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);", "PQS201"),
    ("A.cs", "using var rsa = RSA.Create(2048);", "PQS101"),
    ("A.cs", "var e = ECDiffieHellman.Create();", "PQS301"),
    ("a.rs", "let k = RsaPrivateKey::new(&mut rng, 2048)?;", "PQS101"),
    ("a.rs", "use x25519_dalek::EphemeralSecret;", "PQS301"),
    ("a.php", "$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA]);", "PQS101"),
    ("a.yaml", "alg: RS256", "PQS104"),
    ("a.py", "kem = oqs.KeyEncapsulation('ML-KEM-768')", "PQS901"),
]


@pytest.mark.parametrize("name,code,rule", CASES)
def test_detects(tmp_path: Path, name: str, code: str, rule: str):
    (tmp_path / name).write_text(code + "\n")
    ids = {f.rule_id for f in scan([str(tmp_path)]).findings}
    assert rule in ids, ids


@pytest.mark.parametrize("code", [
    "x = 1  # pqshift: ignore rsa.generate_private_key(1, 2)",
    "# rsa.generate_private_key(65537, 2048) in a comment",
    "// KeyPairGenerator.getInstance(\"RSA\")",
    "h = hashlib.sha256(b'x')",
    "aes = AESGCM(AESGCM.generate_key(bit_length=256))",
])
def test_no_false_positive(tmp_path: Path, code: str):
    (tmp_path / "a.py").write_text(code + "\n")
    assert scan([str(tmp_path)]).findings == []


def test_vendored_dirs_are_skipped(tmp_path: Path):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("crypto.createHash('md5')\n")
    assert scan([str(tmp_path)]).findings == []


def test_rule_ids_unique_and_patterns_compile():
    ids = [r.id for r in RULES]
    assert len(ids) == len(set(ids))
    assert all(r.compiled for r in RULES)


def test_rules_doc_in_sync():
    import importlib.util

    root = Path(__file__).parents[1]
    spec = importlib.util.spec_from_file_location("gen", root / "scripts" / "gen_rules_doc.py")
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    assert (root / "docs" / "RULES.md").read_text(encoding="utf-8") == gen.render(), (
        "docs/RULES.md is stale: run python scripts/gen_rules_doc.py")
