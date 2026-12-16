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

<p align="center"><img src="docs/assets/demo.png" alt="pqshift scanning a project: findings with severity, suggested post-quantum replacement and a prioritized migration plan" width="820"></p>

```bash
pipx install pqshift
pqshift scan .
```

## Why now?

* **Harvest now, decrypt later.** Encrypted traffic recorded today can be decrypted
  once a cryptographically relevant quantum computer exists. Key exchange is the urgent part.
* **The deadlines are set.** NIST IR 8547 deprecates RSA/ECC in **2030** and disallows
  them in **2035**. The EU's coordinated roadmap asks organisations to *start* in **2026**
  and migrate high-risk systems by **2030**. CNSA 2.0 sets similar dates for US national security systems.
* **The first certificate deadlines are in February and March 2027.** Windows stops trusting
  public roots with an ECDSA P-256 key on 23 February 2027, and from 15 March 2027 Chrome
  and Edge reject TLS chains with a P-256 CA anywhere in them (leaf keys are fine). pqshift
  flags such CAs in your chain files, and certificates issued by them.
* **Step one is always an inventory.** You can't migrate what you can't find. Regulators
  increasingly ask for a *Cryptography Bill of Materials (CBOM)*, and pqshift produces one.

## Tested on real code

We ran pqshift on 34 widely used open-source projects (Django, requests, paramiko, certbot,
golang.org/x/crypto, Caddy, MinIO, rustls, Tomcat and more) plus Ubuntu's default server
configs, and checked random samples of 40 critical/high findings by hand. With v0.2.0, 38 of 40
were real cryptography in production code; the two misses were a benchmark script and a test
server's certificate. Results and what we fixed: [docs/blog/2026-12-scanning-34-open-source-projects.md](docs/blog/2026-12-scanning-34-open-source-projects.md).

For v0.3.0 we tried to break it. A labelled corpus of 245 crypto API calls in all 10 languages
([`tests/recall_cases.py`](tests/recall_cases.py)) is now part of the test suite: pqshift
finds all 216 real uses and flags none of the 29 look-alikes (v0.2.0 found 73%). Hostile
files (FIFOs, `/dev/zero` links, megabyte-long lines, unterminated PEM blocks) and over
25,000 fuzzed keys and certificates no longer hang or crash a scan, and file names or code
from the scanned repo cannot inject terminal escapes or Markdown into reports. OpenSSL
(4,633 files) scans in 9 seconds and Kubernetes (8,100 files) in 7. Details in the
[changelog](CHANGELOG.md).

## Features

| | |
|---|---|
| 🔍 **Polyglot source scanning** | Python, Java/Kotlin, Go, JavaScript/TypeScript, C/C++, C#/.NET, Rust, PHP, Ruby, Swift |
| 🐍 **Python AST analysis** | Python files are parsed with the standard `ast` module: import aliases are resolved (`from Crypto.PublicKey import RSA as R; R.generate()`), docstrings and comments are ignored, `usedforsecurity=False` is understood |
| 📉 **Baseline mode** | Accept today's findings once, then fail pull requests only on *new* quantum-vulnerable crypto |
| 🧪 **Knows test code** | Test folders, fixtures, docs, demos, benchmarks, fuzzers and Rust `#[cfg(test)]` modules are capped at LOW, so production findings stand out |
| 🛡️ **Safe on untrusted repos** | Never runs code, reads only regular files inside the scanned folder, survives fuzzed and malformed input, and escapes file names and code before they reach a terminal or report |
| 📜 **Certificates & keys** | PEM, DER, PKCS#8, OpenSSH, `authorized_keys`. Key type, size, curve, signature hash and expiry, parsed by a built-in ASN.1 reader. Flags P-256 CAs in chains, which Windows, Chrome and Edge reject from 2027 |
| ⚙️ **TLS & SSH configs** | nginx, Apache, HAProxy, OpenSSL, sshd, plus TLS settings in Go/Node/Python/Java/.NET code. Flags legacy TLS, weak ciphers and *missing hybrid PQ key exchange* |
| 🌐 **Live endpoints** | `pqshift tls example.com` tells you which hybrid post-quantum groups a server accepts and whether browsers will reject its certificate chain in 2027 |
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
pqshift scan . --write-baseline .pqshift-baseline.json   # accept today's findings
pqshift scan . --baseline .pqshift-baseline.json         # report only new ones
pqshift scan /etc/ssl/certs /etc/nginx --follow-symlinks   # a server's certs and configs
pqshift scan . --profile bsi                    # recommendations per BSI TR-02102 (Germany)
pqshift tls api.example.com mail.example.com:465
pqshift rules            # list all rules
pqshift rules PQS301     # explain one rule
```

Exit codes: `0` nothing at or above `--fail-on` (default `high`), `1` findings, `2` usage or scan error.

Suppress a finding inline with a `pqshift: ignore` comment on the same line:

```python
digest = hashlib.md5(data).hexdigest()  # pqshift: ignore (cache key, not security)
```

### Project defaults

Commit `.pqshift.toml` in the directory you scan to share defaults:

```toml
[pqshift]
exclude = ["docs/*", "legacy/*"]
disable = ["PQS501"]
fail-on = "critical"
no-tests = true
profile = "bsi"
```

`scan DIR` uses `DIR/.pqshift.toml`. Otherwise pqshift uses the file in the current
directory, as long as everything you scan is inside it; that also covers the pre-commit
hook, which passes the names of changed files. Targets outside the current directory get
no project settings, so one project cannot set policy for another. Files you name
explicitly are scanned even if they match `exclude`. Python 3.10 warns and skips the
file; Python 3.11+ uses `tomllib`.

CLI options replace individual settings, including the entire list for `--exclude` or
`--disable`. Use `--include-tests` to override `no-tests = true`.

In CI, a pull request can change `exclude`, `disable` or `fail-on` for its own scan
because `.pqshift.toml` comes from the branch being scanned. Review changes to this
file as carefully as changes to the CI workflow, or use `pqshift scan . --no-config`
to ignore it.

### BSI profile (Germany)

By default pqshift recommends what NIST and the big browsers use, for example
`X25519MLKEM768` in TLS 1.3. `--profile bsi` (or `profile = "bsi"`) switches the advice to
the German BSI's [TR-02102](https://www.bsi.bund.de/dok/TR-02102):

* Post-quantum key exchange only as a hybrid with a classical scheme, with ML-KEM-768 or
  ML-KEM-1024.
* In TLS 1.3 the NIST-curve hybrid groups `SecP384r1MLKEM1024` and `SecP256r1MLKEM768`
  from [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024), which the next TR-02102-2
  will recommend; `X25519MLKEM768` is allowed in addition. For nginx or OpenSSL 3.5+ that
  means `SecP384r1MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768:P-384:P-256`. In closed
  environments without browsers, the TR also lists the Brainpool curves for TLS 1.3
  (RFC 8734); pqshift mentions them but leaves them out of the suggested list.

The profile changes only the recommendations. Findings, severities and baselines stay the
same, and signature advice is unchanged.

### Check a live server

```bash
pqshift tls example.com mail.example.com:465
```

For each server pqshift reports:

* **Post-quantum key exchange.** Whether the server supports `X25519MLKEM768`,
  `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` in TLS 1.3. pqshift asks for each group
  with a minimal handshake of its own, so it works with any Python and OpenSSL version.
  "Supported" means the server names the group in a HelloRetryRequest; a full handshake
  with that group is not attempted. Cloudflare measured that about 0.3% of servers send a
  HelloRetryRequest but then fail the second handshake
  ([IETF TLS list, June 2024](https://mailarchive.ietf.org/arch/msg/tls/0R4OC6FrsdCoGzf_UErTmvGjVKE/)).
  A group counts as "not supported" only when the server refuses it with an alert twice
  and accepts another group on the same address; a timeout or a dropped connection is
  reported as "could not check". Servers that only speak TLS 1.2 are reported too: they
  cannot do hybrid key exchange.
* **The certificate chain.** P-256 CAs that Chrome and Edge reject from 15 March 2027, and
  certificates that expire after the NIST deadlines. Python 3.13+ reads the whole chain the
  server sends; older versions read the server certificate and tell the issuer's curve from
  its signature.

The text report starts with one block per host:

```
example.com:443  TLSv1.3
  hybrid key exchange: X25519MLKEM768 yes, SecP256r1MLKEM768 no, SecP384r1MLKEM1024 no
  chain: example.com (EC P-256) <- Example CA E1 (EC P-384); top issued by Example Root X2
```

An unreachable host makes the run exit with code 2.

### Baseline: only new findings

Most codebases start with hundreds of findings that nobody can fix in one sprint. Record them
once and commit the file:

```bash
pqshift scan . --write-baseline .pqshift-baseline.json
```

From then on, `pqshift scan . --baseline .pqshift-baseline.json` reports and fails only on
findings that are not in the baseline. Findings are matched by rule, file and code line, so
moving code up or down does not make them "new". Run both commands from the same directory,
because file paths are stored relative to the scanned path.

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
      - uses: ManuelMeindl92/pqshift@v0.4.1
        with:
          fail-on: critical      # optional; default "never"
          baseline: .pqshift-baseline.json   # optional; fail only on new findings
```

Findings appear as Code Scanning alerts, the migration plan is written to the job summary,
and the CBOM is attached as a build artifact.

### pre-commit

```yaml
- repo: https://github.com/ManuelMeindl92/pqshift
  rev: v0.4.1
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
| **Certificate chains** | Intermediate or public root CA with an ECDSA P-256 key, certificates issued by one | Windows, Chrome and Edge stop trusting them in February/March 2027 |
| **Already PQC** (info) | ML-KEM, ML-DSA, SLH-DSA, X25519MLKEM768, SecP256r1MLKEM768, liboqs | Tracked so you can measure progress |

Full list with references: [docs/RULES.md](docs/RULES.md).

## How it compares

pqshift is built to be **the first thing you run**: no setup and no dependencies, and its
output feeds the tools you already use (GitHub Code Scanning, Dependency-Track, any SARIF viewer).
It does not replace deep data-flow analysis (CodeQL, Semgrep) or network-wide discovery
appliances. It gets you a credible inventory and plan in minutes.

## Limitations (honest ones)

* Python is analysed structurally (AST); other languages are pattern-based. Both miss
  crypto reached through dynamic dispatch or your own wrappers, and both can flag code that is
  never executed. Precision improves with every rule contribution.
* pqshift cannot tell why MD5 or SHA-1 is used. Checksums and cache keys are flagged like
  password hashing; mark them with `usedforsecurity=False` or `pqshift: ignore`.
* `pqshift tls` connects directly (no HTTP proxy) and speaks TLS from the first byte, so
  STARTTLS ports (SMTP 25/587, IMAP 143) are not supported yet.
* `pqshift tls` reports whoever answers the connection. Behind a TLS-inspecting proxy (common
  in company networks) you see the proxy's chain and groups; check the issuer, or run the
  check from a network without inspection. Behind a load balancer each connection can reach
  a different backend, so a mixed setup can give different answers between runs. A server
  with both an RSA and an ECDSA certificate is checked only for the chain it sends to
  pqshift.
* A clean scan means "no known patterns found", not "certified quantum-safe".

## Contributing

Rules are plain data in [`src/pqshift/rules.py`](src/pqshift/rules.py). Adding a detection for
a new library or language is usually a 5-line pull request: add the API call to
[`tests/recall_cases.py`](tests/recall_cases.py), then a pattern until the test passes. See
[CONTRIBUTING.md](CONTRIBUTING.md). Issues labelled
[`good first issue`](https://github.com/ManuelMeindl92/pqshift/labels/good%20first%20issue)
are a good place to start.

## References

* NIST [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final),
  [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final),
  [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final)
* NIST [IR 8547: Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/ipd)
* BSI [TR-02102 Cryptographic Mechanisms](https://www.bsi.bund.de/dok/TR-02102) and
  IETF [RFC 10024: Post-Quantum Traditional Hybrid Key Agreement for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024)
  (used by `--profile bsi`)
* Google, [Keeping HTTPS connections safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/)
  (P-256 CA distrust, 15 March 2027) and Microsoft's
  [Trusted Root Program announcement](https://github.com/TrustedRootProgram/Program-Requirements/blob/main/Announcements.md)
  (Windows, 23 February 2027)
* [CycloneDX Cryptography Bill of Materials](https://cyclonedx.org/capabilities/cbom/)
* [Open Quantum Safe](https://openquantumsafe.org/)

## License

[Apache-2.0](LICENSE)
