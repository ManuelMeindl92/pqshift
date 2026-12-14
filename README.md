<div align="center">

# pqshift

**Find the cryptography that quantum computers will break, and get a plan to replace it.**

`pqshift` scans source code, TLS/SSH configs, certificates, keys and dependencies for
RSA, ECC, Diffie-Hellman and already-broken crypto. It ranks every finding by
*harvest-now-decrypt-later* risk and maps it to its NIST post-quantum replacement
(ML-KEM, ML-DSA, SLH-DSA).

[![CI](https://github.com/ManuelMeindl92/pqshift/actions/workflows/ci.yml/badge.svg)](https://github.com/ManuelMeindl92/pqshift/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/pqshift.svg)](https://pypi.org/project/pqshift/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![CBOM](https://img.shields.io/badge/CycloneDX-1.6%20CBOM-purple)

</div>

```console
$ pipx install pqshift
$ pqshift scan examples/demo-app

CRITICAL PQS102  python/crypto_utils.py:15
         RSA encryption / key transport (harvest-now-decrypt-later) [RSA]
         > return pub.encrypt(session_key, padding.OAEP(...))
         -> ML-KEM-768 (+ AES-256-GCM) or hybrid X25519MLKEM768
HIGH     PQS622  config/nginx.conf:5
         TLS key exchange without post-quantum hybrid group
         > ssl_ecdh_curve X25519:prime256v1;
         -> X25519MLKEM768:X25519:P-256
...
Summary
  critical: 5  high: 18  medium: 5  low: 0  info: 3
  Quantum readiness score: 0/100
  Not quantum-ready: no post-quantum algorithms found.

Migration plan
  P1 Now: harvest-now-decrypt-later exposure and already-broken crypto
  P2 Next: quantum-vulnerable signatures and keys (deadline 2030-2035)
  ...
```

## Why now?

* **Harvest now, decrypt later.** Encrypted traffic recorded today can be decrypted
  once a cryptographically relevant quantum computer exists. Key exchange is the urgent part.
* **The deadlines are set.** NIST IR 8547 deprecates RSA/ECC in **2030** and disallows
  them in **2035**. The EU's coordinated roadmap asks organisations to *start* in **2026**
  and migrate high-risk systems by **2030**. CNSA 2.0 sets similar dates for US national security systems.
* **Step one is always an inventory.** You can't migrate what you can't find. Regulators
  increasingly ask for a *Cryptography Bill of Materials (CBOM)*, and pqshift produces one.

## Features

| | |
|---|---|
| 🔍 **Polyglot source scanning** | Python, Java/Kotlin, Go, JavaScript/TypeScript, C/C++, C#/.NET, Rust, PHP, Ruby, Swift |
| 📜 **Certificates & keys** | PEM, DER, PKCS#8, OpenSSH, `authorized_keys`. Key type, size, curve, signature hash and expiry, parsed by a built-in ASN.1 reader |
| ⚙️ **TLS & SSH configs** | nginx, Apache, HAProxy, OpenSSL, sshd, plus TLS settings in Go/Node/Python/Java/.NET code. Flags legacy TLS, weak ciphers and *missing hybrid PQ key exchange* |
| 🌐 **Live endpoints** | `pqshift tls example.com` checks the negotiated protocol and the server certificate |
| 📦 **Dependency inventory** | Crypto libraries in `requirements.txt`, `package.json`, `go.mod`, `Cargo.toml`, `pom.xml`, … and whether they support PQC |
| 🧭 **Migration plan** | Findings grouped P1–P4 by risk, each with a concrete replacement and a reference |
| 📤 **Standard outputs** | Text, JSON, **SARIF** (GitHub Code Scanning), **CycloneDX 1.6 CBOM**, Markdown |
| 🪶 **Zero dependencies** | Pure Python standard library. Runs anywhere Python 3.10+ runs, including air-gapped networks |

## Install

```bash
pipx install pqshift          # or: pip install pqshift
docker run --rm -v "$PWD:/scan" ghcr.io/manuelmeindl92/pqshift scan .
```

## Usage

```bash
pqshift scan .                                  # human-readable report
pqshift scan . -f sarif -o pqshift.sarif        # for GitHub Code Scanning / IDEs
pqshift scan . -f cbom  -o cbom.json            # CycloneDX 1.6 CBOM
pqshift scan . -f markdown >> $GITHUB_STEP_SUMMARY
pqshift scan . --no-tests --fail-on critical    # production code only
pqshift tls api.example.com mail.example.com:465
pqshift rules            # list all rules
pqshift rules PQS301     # explain one rule
```

Exit codes: `0` nothing at or above `--fail-on` (default `high`), `1` findings, `2` usage or scan error.

Suppress a finding inline with a `pqshift: ignore` comment on the same line:

```python
digest = hashlib.md5(data).hexdigest()  # pqshift: ignore (cache key, not security)
```

### GitHub Action

```yaml
# .github/workflows/pqshift.yml
name: pqshift
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # to show findings in the Security tab
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ManuelMeindl92/pqshift@v0.1.0
        with:
          fail-on: critical      # optional; default "never"
```

Findings appear as Code Scanning alerts, the migration plan is written to the job summary,
and the CBOM is attached as a build artifact.

### pre-commit

```yaml
- repo: https://github.com/ManuelMeindl92/pqshift
  rev: v0.1.0
  hooks:
    - id: pqshift
```

## What it detects

| Category | Examples | Why it matters |
|---|---|---|
| **Key exchange / encryption** (P1) | RSA-OAEP, ECDH, X25519, DH, TLS groups without ML-KEM | Harvest-now-decrypt-later: today's traffic is already at risk |
| **Already broken** (P1) | MD5, SHA-1, DES/3DES, RC4, ECB, TLS 1.0/1.1, `ssh-rsa`, RSA < 2048 | Insecure today, quantum or not |
| **Signatures & keys** (P2) | RSA, ECDSA, EdDSA, DSA, JWT `RS256/ES256`, X.509 certificates | Forgery after a CRQC exists; long-lived roots and firmware first |
| **Grover** (P3) | AES-128 | Reduced margin. Prefer AES-256 for long-term secrets |
| **Already PQC** (info) | ML-KEM, ML-DSA, SLH-DSA, X25519MLKEM768, liboqs | Tracked so you can measure progress |

Full list with references: [docs/RULES.md](docs/RULES.md).

## How it compares

pqshift is built to be **the first thing you run**: no setup and no dependencies, and its
output feeds the tools you already use (GitHub Code Scanning, Dependency-Track, any SARIF viewer).
It does not replace deep data-flow analysis (CodeQL, Semgrep) or network-wide discovery
appliances. It gets you a credible inventory and plan in minutes.

## Limitations (honest ones)

* Source detection is pattern-based. It will miss crypto reached through dynamic dispatch
  or wrappers, and it can flag code that is never executed. Precision improves with every
  rule contribution.
* `pqshift tls` cannot yet tell whether a server *offers* X25519MLKEM768: Python's `ssl`
  module cannot send that ClientHello. This is on the [roadmap](docs/ROADMAP.md).
* A clean scan means "no known patterns found", not "certified quantum-safe".

## Contributing

Rules are plain data in [`src/pqshift/rules.py`](src/pqshift/rules.py). Adding a detection for
a new library or language is usually a 5-line pull request with a test. See
[CONTRIBUTING.md](CONTRIBUTING.md). Issues labelled
[`good first issue`](https://github.com/ManuelMeindl92/pqshift/labels/good%20first%20issue)
are a good place to start.

## References

* NIST [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final),
  [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final),
  [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final)
* NIST [IR 8547: Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/ipd)
* [CycloneDX Cryptography Bill of Materials](https://cyclonedx.org/capabilities/cbom/)
* [Open Quantum Safe](https://openquantumsafe.org/)

## License

[Apache-2.0](LICENSE)
