"""Hostile and unusual input: nothing may hang, crash or leak into reports."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from pqshift.asn1 import iter_pem_blocks
from pqshift.cli import main
from pqshift.engine import scan
from pqshift.reporters import get_reporter

SRC = str(Path(__file__).parents[1] / "src")
CERT = (Path(__file__).parents[1] / "examples" / "demo-app" / "certs" / "server.crt").read_text()
BIG = 400_000


def _scan_subprocess(path, timeout=60, *extra):
    """Scan in a child process so a regression fails the test instead of hanging it."""
    env = {**os.environ, "PYTHONPATH": SRC}
    start = time.monotonic()
    proc = subprocess.run([sys.executable, "-m", "pqshift", "scan", str(path), "-f", "json",
                           "--fail-on", "never", *extra], env=env, capture_output=True,
                          timeout=timeout)
    assert proc.returncode == 0, proc.stderr.decode()[-500:]
    return json.loads(proc.stdout), time.monotonic() - start


@pytest.mark.parametrize("name,content", [
    ("a.conf", "ssl_ciphers" + " " * BIG),
    ("b.conf", "ssl_ciphers HIGH;\n" * (BIG // 18)),
    ("c.go", "x := tls.Config{CurvePreferences: []tls.CurveID{" * (BIG // 48)),
    ("d.pem", "-----BEGIN CERTIFICATE-----\n" * (BIG // 28)),
    ("e.pub", "ssh-rsa " + "A" * BIG),
    ("f.py", "x = " + "-" * 100_000 + "1\n"),
    ("g.conf", "SSLCipherSuite" + "\t" * BIG),
    ("h.cnf", "Groups =" + " " * BIG),
])
def test_hostile_files_finish_quickly(tmp_path, name, content):
    (tmp_path / name).write_text(content, encoding="utf-8")
    _, seconds = _scan_subprocess(tmp_path)
    assert seconds < 20


def test_many_hits_are_capped(tmp_path):
    (tmp_path / "gen.go").write_text("h := md5.Sum(x)\n" * 5000, encoding="utf-8")
    findings = scan([str(tmp_path)]).findings
    assert len(findings) == 200 and findings[-1].details.get("more_in_file")


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs FIFOs and symlinks")
def test_special_files_and_symlinks_are_skipped(tmp_path):
    os.mkfifo(tmp_path / "pipe.conf")
    os.symlink("/dev/zero", tmp_path / "zero.pem")
    os.symlink(".", tmp_path / "loop")
    (tmp_path / "real.py").write_text("h = hashlib.md5(x)\n", encoding="utf-8")
    os.symlink(tmp_path / "real.py", tmp_path / "link.py")
    outside = tmp_path.parent / f"{tmp_path.name}-outside.py"
    outside.write_text("h = hashlib.sha1(x)\n", encoding="utf-8")
    os.symlink(outside, tmp_path / "shared.py")
    # link.py points into the tree: scanned once, as real.py. shared.py and zero.pem leave
    # the tree and are only followed with --follow-symlinks; /dev/zero is never read.
    report, _ = _scan_subprocess(tmp_path, 30)
    assert [f["file"] for f in report["findings"]] == ["real.py"]
    report, _ = _scan_subprocess(tmp_path, 30, "--follow-symlinks")
    assert sorted(f["file"] for f in report["findings"]) == ["real.py", "shared.py"]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs symlinks")
def test_chained_symlinks_are_scanned_once(tmp_path):
    # /etc/ssl/certs: hash name -> file name in the same directory -> file elsewhere
    outside = tmp_path.parent / f"{tmp_path.name}-store"
    outside.mkdir()
    (outside / "real.py").write_text("h = hashlib.md5(x)\n", encoding="utf-8")
    os.symlink(outside / "real.py", tmp_path / "named.py")
    os.symlink("named.py", tmp_path / "1a2b3c4d.py")
    report, _ = _scan_subprocess(tmp_path, 30, "--follow-symlinks")
    assert [f["file"] for f in report["findings"]] == ["named.py"]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs symlinks")
def test_skipped_symlinks_are_reported(tmp_path, capsys):
    outside = tmp_path.parent / f"{tmp_path.name}-ca.pem"
    outside.write_text(CERT, encoding="utf-8")
    os.symlink(outside, tmp_path / "ca.pem")
    assert main(["scan", str(tmp_path), "--fail-on", "never"]) == 0
    err = capsys.readouterr().err
    assert "skipped 1 symbolic link" in err and "no files were scanned" in err


def test_utf16_and_bom_files(tmp_path):
    (tmp_path / "a.cs").write_bytes("var h = MD5.Create();\r\n".encode("utf-16"))
    (tmp_path / "b.py").write_bytes(b"\xef\xbb\xbfh = hashlib.md5(x)\n")
    assert {f.file for f in scan([str(tmp_path)]).findings} == {"a.cs", "b.py"}


def test_unterminated_pem_does_not_swallow_the_next_block():
    text = CERT + "\n-----BEGIN CERTIFICATE-----\nAAAA\n" + CERT
    assert len([b for b in iter_pem_blocks(text) if len(b[1]) > 100]) == 2


def test_pem_string_in_parser_code_is_not_a_key(tmp_path):
    (tmp_path / "parse.rs").write_text(
        'if l == "-----BEGIN PRIVATE KEY-----" { x() }\n'
        'if l == "-----BEGIN ENCRYPTED PRIVATE KEY-----" { y() }\n'
        'let end = "-----END PRIVATE KEY-----";\n', encoding="utf-8")
    assert [f for f in scan([str(tmp_path)]).findings if f.rule_id.startswith("PQS61")] == []


def test_untrusted_text_is_sanitised(tmp_path):
    (tmp_path / "nginx.conf").write_text(
        'ssl_ecdh_curve "\x1b]0;pwned\x07|<img src=https://evil.example/x.png>";\n',
        encoding="utf-8")
    (tmp_path / "a[b]_c.py").write_text("h = hashlib.md5(x)  # \u202e hidden\n",
                                        encoding="utf-8")
    result = scan([str(tmp_path)])
    text = get_reporter("text")(result)
    md = get_reporter("markdown")(result)
    assert "\x1b" not in text and "\u202e" not in text and "\\u001b" in text
    assert "<img" not in md and "a\\[b\\]\\_c.py" in md


def test_definitions_are_not_uses(tmp_path):
    (tmp_path / "a.py").write_text("def md5(path):\n    pass\nclass SHA1(Base):\n    pass\n",
                                   encoding="utf-8")
    (tmp_path / "b.go").write_text("func SHA1(b []byte) []byte {\n", encoding="utf-8")
    assert scan([str(tmp_path)]).findings == []


def test_unwritable_output_is_an_error(tmp_path):
    assert main(["scan", str(tmp_path), "-o", str(tmp_path / "missing" / "r.json")]) == 2


def test_empty_scan_warns(tmp_path, capsys):
    assert main(["scan", str(tmp_path)]) == 0
    assert "no files were scanned" in capsys.readouterr().err


def test_markdown_survives_a_legacy_console_encoding(tmp_path):
    (tmp_path / "a.go").write_text("h := md5.Sum(x)\n", encoding="utf-8")
    env = {**os.environ, "PYTHONPATH": SRC, "PYTHONIOENCODING": "cp1252"}
    proc = subprocess.run([sys.executable, "-m", "pqshift", "scan", str(tmp_path), "-f",
                           "markdown", "--fail-on", "never"], env=env, capture_output=True)
    assert proc.returncode == 0, proc.stderr.decode()[-300:]
    assert "🟠".encode() in proc.stdout


def test_corrupt_ssh_public_keys_are_not_reported(tmp_path):
    good = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
    (tmp_path / "authorized_keys").write_text(
        "ssh-rsa " + "A" * 400 + "\n"  # zero-filled blob
        + "ssh-rsa " + good.split()[1] + " wrong type in front\n"
        + good + " real\n", encoding="utf-8")
    findings = scan([str(tmp_path)]).findings
    assert [(f.line, f.algorithm) for f in findings] == [(3, "Ed25519")]


def test_mutated_keys_never_crash(tmp_path):
    """A small, deterministic version of the fuzzing run done for 0.3.0."""
    import base64
    import random

    from pqshift.engine import scan_file

    rnd = random.Random(2026)
    fixtures = Path(__file__).parent / "fixtures"
    seeds = [(p.suffix, p.read_bytes()) for p in sorted(fixtures.rglob("*")) if p.is_file()]
    seeds.append((".crt", CERT.encode()))
    body = "".join(CERT.splitlines()[1:-1])
    der = base64.b64decode(body)
    for i in range(600):
        if i % 2:
            suffix, data = rnd.choice(seeds)
            b = bytearray(data)
            for _ in range(rnd.randint(1, 8)):
                j = rnd.randrange(len(b))
                junk = bytes(rnd.randrange(256) for _ in range(rnd.randint(0, 4)))
                b[j:j + rnd.randint(0, 4)] = junk
            data = bytes(b)
        else:  # mutate inside the DER so the PEM wrapper still parses
            d = bytearray(der)
            for _ in range(rnd.randint(1, 6)):
                j = rnd.randrange(len(d))
                d[j] = rnd.randrange(256) if rnd.random() < 0.7 else 0x84
            enc = base64.b64encode(bytes(d)).decode()
            pem = f"-----BEGIN CERTIFICATE-----\n{enc}\n-----END CERTIFICATE-----\n"
            data = pem.encode()
            suffix = ".pem"
        path = tmp_path / f"k{suffix}"
        path.write_bytes(data)
        for f in scan_file(path, path.name):
            assert f.algorithm and f.message.strip()
