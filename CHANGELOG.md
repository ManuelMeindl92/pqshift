# Changelog

## 0.1.0 (unreleased)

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
