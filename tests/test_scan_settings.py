"""Scan-root defaults, precedence and diagnostics at the CLI boundary."""

import json
import sys

import pytest

from pqshift.cli import main

requires_toml = pytest.mark.skipif(sys.version_info < (3, 11), reason="needs tomllib")


@requires_toml
def test_scan_defaults_and_explicit_overrides(tmp_path, capsys):
    (tmp_path / ".pqshift.toml").write_text("""[pqshift]
exclude = ["legacy/*"]
disable = ["pqs401"]
no-tests = true
fail-on = "never"
""")
    (tmp_path / "legacy").mkdir()
    for name in ("app.go", "legacy/old.go", "app_test.go"):
        (tmp_path / name).write_text("k, _ := rsa.GenerateKey(r, 2048)\n")
    (tmp_path / "hash.py").write_text("hashlib.md5(b'x')\n")
    scan = ["scan", str(tmp_path), "-f", "json"]
    assert main(scan) == 0
    report = json.loads(capsys.readouterr().out)
    assert [f["file"] for f in report["findings"]] == ["app.go"]

    # Even an explicit value equal to the built-in default wins.
    assert main([*scan, "--fail-on", "high"]) == 1
    capsys.readouterr()
    assert (
        main([*scan, "-e", "app.go", "-e", "unused", "--disable", "PQS501", "--include-tests"]) == 0
    )
    report = json.loads(capsys.readouterr().out)
    assert {f["file"] for f in report["findings"]} == {"legacy/old.go", "hash.py", "app_test.go"}


@requires_toml
def test_implicit_root_and_single_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".pqshift.toml").write_text('[pqshift]\nfail-on = "medium"\n')
    (tmp_path / "app.py").write_text("hashlib.sha1(b'')\n")
    assert main(["scan"]) == 1
    assert main(["scan", "app.py"]) == 1
    assert main(["scan", "--no-config"]) == 0


@requires_toml
@pytest.mark.parametrize(
    "text",
    [
        "[",
        "pqshift = 1",
        '[pqshift]\nexclude = "*"',
        "[pqshift]\ndisable = [1]",
        '[pqshift]\nno-tests = "false"',
        "[pqshift]\nfail-on = 0",
        '[pqshift]\nfail-on = "oops"',
        '[pqshift]\nprofile = "nist"',
        "[pqshift]\nprofile = true",
        '[pqshift]\noutput = "not-allowed"',
    ],
)
def test_invalid_settings(tmp_path, text, capsys):
    (tmp_path / ".pqshift.toml").write_text(text)
    assert main(["scan", str(tmp_path)]) == 2
    captured = capsys.readouterr()
    assert not captured.out and ".pqshift.toml" in captured.err


def test_independent_roots_do_not_share_configuration(tmp_path, capsys):
    other = tmp_path / "other"
    other.mkdir()
    (other / "app.py").write_text("pass\n")
    (tmp_path / ".pqshift.toml").write_text("[")
    assert main(["scan", str(tmp_path), str(other)]) == 0
    assert not capsys.readouterr().err


def test_no_tomllib_warns_only_for_existing_config(tmp_path, capsys, monkeypatch):
    (tmp_path / "app.py").write_text("pass\n")
    monkeypatch.setitem(sys.modules, "tomllib", None)
    scan = ["scan", str(tmp_path), "-f", "json"]
    assert main(scan) == 0
    assert not capsys.readouterr().err
    (tmp_path / ".pqshift.toml").write_text('[pqshift]\nfail-on = "medium"\n')
    (tmp_path / "app.py").write_text("hashlib.sha1(b'')\n")
    assert main(scan) == 0
    captured = capsys.readouterr()
    assert "warning" in captured.err and ".pqshift.toml" in captured.err
    assert json.loads(captured.out)["findings"]


def test_config_symlink_is_not_loaded(tmp_path, capsys):
    root = tmp_path / "project"
    root.mkdir()
    (root / "app.py").write_text("pass\n")
    target = tmp_path / "external.toml"
    target.write_text("[")
    try:
        (root / ".pqshift.toml").symlink_to(target)
    except OSError:
        pytest.skip("symlinks unavailable")
    assert main(["scan", str(root)]) == 0
    assert "ignoring symbolic link" in capsys.readouterr().err


@requires_toml
def test_file_lists_use_the_current_directory(tmp_path, tmp_path_factory, monkeypatch, capsys):
    """The pre-commit hook passes changed files, and `scan src` names a subfolder:
    both use the project's settings from the current directory."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".pqshift.toml").write_text('[pqshift]\ndisable = ["PQS401"]\n')
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("hashlib.md5(b'')\n")
    (tmp_path / "src" / "b.py").write_text("hashlib.md5(b'')\n")
    assert main(["scan", "src/a.py", "src/b.py"]) == 0
    assert main(["scan", "src"]) == 0
    assert main(["scan", "src", "--no-config"]) == 1
    outside = tmp_path_factory.mktemp("elsewhere") / "app.py"
    outside.write_text("hashlib.md5(b'')\n")
    assert main(["scan", str(outside)]) == 1  # not inside this project: no settings
    capsys.readouterr()
