# Changelog

## 0.2.0

* **Baseline mode.** `--write-baseline FILE` records today's findings; `--baseline FILE`
  reports and fails only on new ones. Matching ignores line numbers, so moved code stays
  known. Also available as the `baseline` input of the GitHub Action.
* **Python AST analysis** with the standard `ast` module: import aliases are resolved
  (`RSA as R; R.generate()`), matches in docstrings and trailing comments are dropped, and
  `usedforsecurity=False` is understood, including when passed through `**kwargs`. Files that
  do not parse fall back to the pattern rules.
* **More test code recognised:** folders ending in `test`/`tests` (`caddytest/`,
  `integration_tests/`), `testutil/`, `testdata/`-style names, cram tests (`*.t`), Rust
  `#[cfg(test)]` modules and `#[test]` functions, benchmarks (`benches/`, `#[cfg(bench)]`,
  `*speedtest*`), and keys or snippets inside Markdown/reStructuredText docs. (#1, #2)
* **Hybrid awareness:** classical algorithms inside files dedicated to a post-quantum hybrid
  (`kex_mlkem.py`, `ssh/mldsa.go`, `Hybrid.py`) are capped at MEDIUM with an explanation.
* Go's `crypto/mlkem` and `crypto/mldsa` packages are detected as post-quantum.
* On the 34-project evaluation corpus: production findings rated critical went from 90 to 63
  and high from 456 to 384; 17 additional real findings in production Python code.
* SARIF `partialFingerprints` now normalise whitespace inside the code line.
* pqshift no longer scans its own reports and baselines (`.json`/`.sarif`). Before, the
  GitHub Action's job summary could count findings twice.

## 0.1.1

Precision fixes from a real-world evaluation on 35 popular open-source projects
(Django, requests, paramiko, PyJWT, certbot, Twisted, x/crypto, Caddy, MinIO, rustls,
Tomcat, ssh2, node-forge, ...) and Ubuntu's default server configs.

* Findings in test code, fixtures and examples are tagged `context: test` and capped at
  severity LOW (they made up ~60% of all findings). `--no-tests` skips them entirely.
* `usedforsecurity=False` on MD5/SHA-1 calls is respected.
* SSH config checks no longer run on source code (false positive in Twisted).
* Documentation lines (`:param`, `@return`, `>>>`) are no longer scanned.
* Verdict no longer calls a project "not quantum-ready" because of library inventory alone.

## 0.1.0

First public release.

* Source scanning for RSA, ECDSA, EdDSA, DSA, ECDH/X25519, DH, MD5, SHA-1, DES/3DES/RC4, ECB,
  AES-128 and JWT RS/ES/PS algorithms across 10 languages
* Detection of post-quantum algorithms already in use (ML-KEM, ML-DSA, SLH-DSA, hybrids)
* Certificate and key parsing (PEM, DER, PKCS#8, OpenSSH, authorized_keys) with a built-in DER reader
* TLS/SSH configuration checks (nginx, Apache, HAProxy, OpenSSL, sshd, Go, Node, Python, Java, .NET)
* Dependency inventory for PyPI, npm, Go, Cargo and Maven manifests
* `pqshift tls` for live endpoints
* Output: text, JSON, SARIF 2.1.0, CycloneDX 1.6 CBOM, Markdown
* Prioritised migration plan and quantum readiness score
* GitHub Action, pre-commit hook and Docker image
