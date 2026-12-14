import json
from pathlib import Path

import pytest

from pqshift.cli import main
from pqshift.engine import scan

DEMO = Path(__file__).parents[1] / "examples" / "demo-app"


@pytest.mark.parametrize("name,text,rule", [
    ("nginx.conf", "ssl_protocols TLSv1.1 TLSv1.2;", "PQS621"),
    ("nginx.conf", "ssl_ecdh_curve X25519:secp384r1;", "PQS622"),
    ("nginx.conf", "ssl_ciphers 'RC4-SHA:HIGH';", "PQS623"),
    ("openssl.cnf", "MinProtocol = TLSv1", "PQS621"),
    ("sshd_config", "KexAlgorithms curve25519-sha256", "PQS631"),
    ("sshd_config", "PubkeyAcceptedAlgorithms +ssh-rsa", "PQS632"),
    ("requirements.txt", "pycrypto==2.6.1", "PQS702"),
    ("package.json", '{"dependencies": {"node-forge": "1.0"}}', "PQS701"),
])
def test_config_rules(tmp_path, name, text, rule):
    (tmp_path / name).write_text(text + "\n")
    assert rule in {f.rule_id for f in scan([str(tmp_path)]).findings}


@pytest.mark.parametrize("name,text", [
    ("nginx.conf", "ssl_protocols TLSv1.2 TLSv1.3;"),
    ("nginx.conf", "ssl_ecdh_curve X25519MLKEM768:X25519;"),
    ("nginx.conf", "ssl_ciphers HIGH:!aNULL:!MD5:!RC4;"),
    ("sshd_config", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256"),
    ("sshd_config", "HostKeyAlgorithms ssh-ed25519,rsa-sha2-512"),
    ("requirements.txt", "requests==2.31"),
])
def test_config_clean(tmp_path, name, text):
    (tmp_path / name).write_text(text + "\n")
    problems = [f for f in scan([str(tmp_path)]).findings if f.severity.value != "info"]
    assert problems == []


def test_demo_end_to_end_formats(tmp_path, capsys):
    for fmt in ("json", "sarif", "cbom", "markdown", "text"):
        out = tmp_path / f"r.{fmt}"
        code = main(["scan", str(DEMO), "-f", fmt, "-o", str(out)])
        assert code == 1
        body = out.read_text()
        if fmt in ("json", "sarif", "cbom"):
            json.loads(body)
    sarif = json.loads((tmp_path / "r.sarif").read_text())
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]
    cbom = json.loads((tmp_path / "r.cbom").read_text())
    assert cbom["specVersion"] == "1.6"
    types = {c.get("cryptoProperties", {}).get("assetType") for c in cbom["components"]}
    assert {"algorithm", "certificate", "protocol"} <= types


def test_ignored_line_in_demo():
    hits = [f for f in scan([str(DEMO)]).findings if f.rule_id == "PQS401"]
    assert len(hits) == 1  # the second md5 call carries 'pqshift: ignore'


def test_exit_codes(tmp_path):
    (tmp_path / "a.py").write_text("hashlib.sha1(b'')\n")  # medium
    assert main(["scan", str(tmp_path), "-o", str(tmp_path / "o")]) == 0
    assert main(["scan", str(tmp_path), "--fail-on", "medium", "-o", str(tmp_path / "o")]) == 1
    assert main(["scan", str(tmp_path / "missing")]) == 2


def test_readiness_score_bounds():
    res = scan([str(DEMO)])
    assert 0 <= res.readiness_score() < 50


def test_verdict_ignores_library_inventory(tmp_path):
    from pqshift.reporters import verdict

    (tmp_path / "package.json").write_text('{"dependencies": {"jsonwebtoken": "9"}}\n')
    res = scan([str(tmp_path)])
    assert res.readiness_score() == 100
    assert verdict(res) == "No quantum-vulnerable cryptography detected."


def test_test_paths_are_capped_and_can_be_skipped(tmp_path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "app_test.go").write_text("k, _ := rsa.GenerateKey(r, 2048)\n")
    (tmp_path / "main.go").write_text("k, _ := rsa.GenerateKey(r, 2048)\n")
    res = scan([str(tmp_path)])
    sev = {f.file: f.severity.value for f in res.findings}
    assert sev == {"main.go": "high", "tests/app_test.go": "low"}
    from pqshift.engine import ScanOptions
    res = scan([str(tmp_path)], ScanOptions(include_tests=False))
    assert [f.file for f in res.findings] == ["main.go"]


def test_usedforsecurity_false_is_respected(tmp_path):
    (tmp_path / "a.py").write_text(
        "h = hashlib.md5(b'x', usedforsecurity=False)\nh2 = hashlib.md5(b'x')\n")
    assert [f.line for f in scan([str(tmp_path)]).findings] == [2]


def test_ssh_rule_not_applied_to_code(tmp_path):
    (tmp_path / "ssh").mkdir()
    (tmp_path / "ssh" / "kex.py").write_text("kexAlgorithms = _kexAlgorithms.copy()\n")
    assert scan([str(tmp_path)]).findings == []
