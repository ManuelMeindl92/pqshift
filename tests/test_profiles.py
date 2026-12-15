"""--profile bsi: BSI TR-02102 recommendations instead of the NIST defaults."""

import json
import sys

import pytest

from pqshift.cli import main
from pqshift.engine import ScanOptions, scan
from pqshift.models import Primitive, ScanResult, Threat
from pqshift.profiles import BSI_TR_02102, RFC_10024, apply
from pqshift.scanners import make_finding

NGINX = "server {\n  ssl_protocols TLSv1 TLSv1.2;\n  ssl_ecdh_curve X25519:prime256v1;\n}\n"
KEX = "k = ec.generate_private_key(ec.SECP256R1())\nshared = k.exchange(ec.ECDH(), peer)\n"


@pytest.fixture
def project(tmp_path):
    (tmp_path / "nginx.conf").write_text(NGINX, encoding="utf-8")
    (tmp_path / "kex.py").write_text(KEX, encoding="utf-8")
    return tmp_path


def _by_rule(result):
    return {f.rule_id: f for f in result.findings}


def test_default_profile_recommends_x25519mlkem768(project):
    found = _by_rule(scan([str(project)]))
    assert found["PQS622"].replacement == "X25519MLKEM768:X25519:P-256"
    assert BSI_TR_02102 not in found["PQS622"].references


def test_bsi_profile_recommends_rfc_10024_nist_curve_groups(project):
    result = scan([str(project)], ScanOptions(profile="bsi"))
    found = _by_rule(result)
    assert result.profile == "bsi"
    assert found["PQS622"].replacement.startswith("SecP384r1MLKEM1024:SecP256r1MLKEM768:")
    assert "SecP384r1MLKEM1024" in found["PQS621"].replacement
    assert "hybrid" in found["PQS301"].replacement
    assert "ML-KEM-768 or ML-KEM-1024" in found["PQS301"].remediation
    for rid in ("PQS301", "PQS622"):
        assert found[rid].references[-2:] == [BSI_TR_02102, RFC_10024]
    # signatures have no BSI-specific text: unchanged
    assert found["PQS201"].replacement == "ML-DSA-65 (FIPS 204)"


def test_profile_changes_advice_not_findings(project):
    def key(result):
        return sorted((f.rule_id, f.fingerprint, f.severity.name) for f in result.findings)

    assert key(scan([str(project)])) == key(scan([str(project)], ScanOptions(profile="bsi")))


def test_shared_reference_lists_are_not_mutated():
    shared = ["https://example"]
    findings = [make_finding("PQS622", "x", algorithm="a", primitive=Primitive.KEY_AGREE,
                             threat=Threat.SHOR, message="m", replacement="r",
                             references=shared) for _ in range(2)]
    apply(ScanResult(targets=["x"], findings=findings), "bsi")
    assert shared == ["https://example"]
    for f in findings:
        assert f.references == ["https://example", BSI_TR_02102, RFC_10024]


def test_cli_flag_text_and_json(project, capsys):
    assert main(["scan", str(project), "--profile", "bsi", "--fail-on", "never"]) == 0
    assert "profile: BSI TR-02102" in capsys.readouterr().out
    assert main(["scan", str(project), "--profile", "bsi", "-f", "json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["tool"]["profile"] == "bsi"
    assert main(["scan", str(project), "-f", "markdown", "--fail-on", "never",
                 "--profile", "bsi"]) == 0
    assert "Recommendations follow BSI TR-02102." in capsys.readouterr().out


def test_unknown_profile_is_rejected(project, capsys):
    with pytest.raises(SystemExit):
        main(["scan", str(project), "--profile", "nist"])
    with pytest.raises(ValueError):
        apply(ScanResult(targets=[]), "nist")


@pytest.mark.skipif(sys.version_info < (3, 11), reason="needs tomllib")
def test_profile_from_settings_file_and_override(project, capsys):
    (project / ".pqshift.toml").write_text('[pqshift]\nprofile = "bsi"\n', encoding="utf-8")
    main(["scan", str(project), "-f", "json"])
    assert json.loads(capsys.readouterr().out)["tool"]["profile"] == "bsi"
    main(["scan", str(project), "-f", "json", "--profile", "default"])
    assert json.loads(capsys.readouterr().out)["tool"]["profile"] == "default"


def test_rfc_10024_groups_in_code_count_as_post_quantum(tmp_path):
    (tmp_path / "main.go").write_text(
        "var c = tls.Config{CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}}\n"
        "var d = []tls.CurveID{tls.SecP256r1MLKEM768}\n", encoding="utf-8")
    assert [(f.rule_id, f.line) for f in scan([str(tmp_path)]).findings] == [
        ("PQS901", 1), ("PQS901", 2)]
