"""Tests for test-code detection, the Python AST pass and baselines."""

import json

import pytest

from pqshift.cli import main
from pqshift.engine import ScanOptions, is_test_path, scan
from pqshift.rust_tests import rust_test_ranges


@pytest.mark.parametrize("path", [
    "caddytest/leaf.key", "integration_tests/a.py", "go-tests/k.pem", "testutil/keys.go",
    "test_utils/x.py", "testvectors/rsa.json", "jose-util/jose-util.t", "a/test/b.c",
])
def test_more_test_paths(path):
    assert is_test_path(path)


@pytest.mark.parametrize("path", [
    "latest/main.go", "contest/a.py", "attest/x.go", "protest/x", "greatest/a.rs",
    "src/attestation/x.go", "pytest_plugin.py", "manifest/x.yaml",
])
def test_not_test_paths(path):
    assert not is_test_path(path)


RUST = '''use rsa::RsaPrivateKey;
fn prod() { let s = "}"; let c = '{'; let k = RsaPrivateKey::new(&mut rng, 2048); }
#[cfg(not(test))]
fn other() {}

#[cfg(test)]
mod tests {
    const K: &str = r#"}}}"#;
    #[test]
    fn t() { let k = RsaPrivateKey::new(&mut rng, 2048); }
}
fn after() { let k = RsaPrivateKey::new(&mut rng, 2048); }
#[tokio::test]
async fn t2() {
    // }
    let k = RsaPrivateKey::new(&mut rng, 2048);
}
'''


def test_rust_test_ranges():
    assert rust_test_ranges(RUST) == [(6, 11), (13, 17)]


def test_rust_inline_tests_are_capped(tmp_path):
    (tmp_path / "lib.rs").write_text(RUST)
    res = scan([str(tmp_path)])
    by_line = {f.line: f for f in res.findings if f.rule_id == "PQS101"}
    assert by_line[2].severity.value == "high" and by_line[12].severity.value == "high"
    assert by_line[10].details["context"] == "test" and by_line[10].severity.value == "low"
    assert by_line[16].details["context"] == "test"
    res = scan([str(tmp_path)], ScanOptions(include_tests=False))
    assert sorted({f.line for f in res.findings if f.rule_id == "PQS101"}) == [2, 12]


PY = '''"""Docs mention hashlib.md5 and rsa.generate_private_key only."""
import hashlib
from Crypto.PublicKey import RSA as R
from Crypto.Cipher import AES
from cryptography.hazmat.primitives.asymmetric import ec as curve


def f(data, key):
    """Example: hashlib.sha1(data)"""
    k = R.generate(2048)
    c = AES.new(key, AES.MODE_ECB)
    p = curve.generate_private_key(curve.SECP256R1())
    h = hashlib.new("md5", data, usedforsecurity=False)
    h2 = hashlib.new("md5", **{"usedforsecurity": False})
    x = hashlib.sha256(data)  # replaced hashlib.md5
    return k, c, p, h, h2, x
'''


def test_python_ast(tmp_path):
    (tmp_path / "a.py").write_text(PY)
    got = {(f.line, f.rule_id) for f in scan([str(tmp_path)]).findings}
    assert got == {(10, "PQS101"), (11, "PQS404"), (12, "PQS201")}


def test_python_ast_falls_back_on_syntax_error(tmp_path):
    (tmp_path / "old.py").write_text("print 'x'\nh = hashlib.md5(data)\n")
    assert [f.rule_id for f in scan([str(tmp_path)]).findings] == ["PQS401"]


def _rsa_go(lines):
    return "".join(f"k{i}, _ := rsa.GenerateKey(r, 2048)\n" for i in lines)


def test_baseline_reports_only_new(tmp_path, capsys):
    src = tmp_path / "src"
    src.mkdir()
    (src / "main.go").write_text(_rsa_go([1, 2]))
    base = tmp_path / "base.json"
    assert main(["scan", str(src), "--write-baseline", str(base)]) == 0
    doc = json.loads(base.read_text())
    assert doc["format"] == "pqshift-baseline/v1" and len(doc["findings"]) == 2

    # unchanged code, shifted down by two lines: nothing new
    (src / "main.go").write_text("// header\n\n" + _rsa_go([1, 2]))
    capsys.readouterr()
    assert main(["scan", str(src), "--baseline", str(base), "-f", "json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["findings"] == [] and out["summary"]["baselined"] == 2
    assert "since the baseline" in out["summary"]["verdict"]

    # one new RSA key: reported, build fails
    (src / "main.go").write_text(_rsa_go([1, 2, 3]))
    assert main(["scan", str(src), "--baseline", str(base), "-f", "json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert [f["line"] for f in out["findings"]] == [3]


def test_baseline_counts_duplicates(tmp_path, capsys):
    (tmp_path / "a.go").write_text("k, _ := rsa.GenerateKey(r, 2048)\n")
    base = tmp_path / "b.json"
    main(["scan", str(tmp_path / "a.go"), "--write-baseline", str(base)])
    (tmp_path / "a.go").write_text("k, _ := rsa.GenerateKey(r, 2048)\n" * 2)
    capsys.readouterr()
    assert main(["scan", str(tmp_path / "a.go"), "--baseline", str(base), "-f", "json"]) == 1
    assert len(json.loads(capsys.readouterr().out)["findings"]) == 1


def test_bad_baseline_is_an_error(tmp_path):
    (tmp_path / "b.json").write_text("{}")
    assert main(["scan", str(tmp_path), "--baseline", str(tmp_path / "b.json")]) == 2


@pytest.mark.parametrize("path", ["docs/howto.rst", "README.md", "pct-speedtest.py",
                                  "benches/sign.rs", "benchmarks/a.go"])
def test_docs_and_benchmarks_are_test_context(path):
    assert is_test_path(path)


def test_rust_bench_module_is_test_context():
    src = "fn a() {}\n#[cfg(bench)]\nmod benchmarks {\n    fn b() {}\n}\n"
    assert rust_test_ranges(src) == [(2, 5)]


def test_hybrid_file_is_capped_at_medium(tmp_path):
    code = ("import (\n\t\"crypto/ecdh\"\n\t\"crypto/mlkem\"\n)\n"
            "k, _ := ecdh.X25519().GenerateKey(rand.Reader)\n"
            "d, _ := mlkem.GenerateKey768()\n")
    (tmp_path / "kex_mlkem.go").write_text(code)
    (tmp_path / "kex.go").write_text(code)
    res = scan([str(tmp_path)])
    hybrid = [f for f in res.findings if f.file == "kex_mlkem.go" and f.rule_id == "PQS301"]
    plain = [f for f in res.findings if f.file == "kex.go" and f.rule_id == "PQS301"]
    assert hybrid and all(f.severity.value == "medium" for f in hybrid)
    assert hybrid[0].details["context"] == "hybrid"
    assert plain and all(f.severity.value == "critical" for f in plain)


@pytest.mark.parametrize("fmt", ["json", "sarif", "cbom"])
def test_own_reports_are_not_rescanned(tmp_path, fmt):
    (tmp_path / "main.go").write_text("k, _ := rsa.GenerateKey(r, 2048)\n")
    before = len(scan([str(tmp_path)]).findings)
    main(["scan", str(tmp_path), "-f", fmt, "-o", str(tmp_path / f"report.{fmt}"),
          "--fail-on", "never"])
    main(["scan", str(tmp_path), "--write-baseline", str(tmp_path / ".pqshift-baseline.json")])
    assert len(scan([str(tmp_path)]).findings) == before
