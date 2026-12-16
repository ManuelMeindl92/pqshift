# Changelog

## 0.4.1

Fixes to `pqshift tls` after a test run against twelve local servers. Found, reported and
patched by Michal Napiorkowski (IRONDOTS).

* **No more false "not supported".** In 0.4.0 a probe that got no answer (timeout,
  connection reset, silent close) counted as a rejection, so a flaky network or a rate
  limiter could produce a wrong PQS622. Now a group counts as not supported only when the
  server refuses it with an alert, twice, and accepts another group on the same address.
  Anything else is reported as "could not check" and gives no PQS622.
* **Servers that only offer P-384 or P-521.** The control handshake asked only for X25519
  and P-256, so a TLS 1.3 server limited to `secp384r1` got no finding at all. The control
  now offers X25519, P-256, P-384, P-521 and X448 in one ClientHello.
* **One block per host at the top of the text report** with the TLS version, the answer for
  each hybrid group (yes, no, could not check) and the chain with key types. Markdown
  reports get an "Endpoints" section, JSON reports a `hosts` list. PQS624 now says the server
  names the group in a HelloRetryRequest; a full handshake with it is not attempted.
* **TLS inspection.** Reports from `pqshift tls` end with a note that a TLS-inspecting proxy
  answers in place of the server; the README lists this with load balancers and dual
  certificates under Limitations.
* **Leaf expiry under a P-256 CA.** PQS605 now says when the server certificate expires: if
  before 15 March 2027, the renewal must come from a P-384 or RSA CA; if after, the
  certificate has to be replaced before the cutoff.
* `--profile bsi`: when a server supports only `X25519MLKEM768`, PQS624 adds the TR-02102
  recommendation to also enable `SecP384r1MLKEM1024` and `SecP256r1MLKEM768`.
* IPv6 targets: `[::1]:443`, `[2001:db8::1]` and bare `::1` work.
* An unreachable host now makes `pqshift tls` exit with code 2, also when other hosts in
  the same run worked.
* Reports say "checked N host(s)" and "in N host(s)" for `pqshift tls`, instead of files.

## 0.4.0

* **`pqshift tls` now answers the two questions admins ask first.**
  * Does the server accept hybrid post-quantum key exchange? pqshift checks
    `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` one by one with a
    minimal TLS 1.3 ClientHello that lists a single group and no key share: a server
    that supports the group has to answer with a HelloRetryRequest naming it. No
    post-quantum crypto is needed on the client, so this works on any Python. Accepted
    groups are reported as PQS624 (info). TLS 1.3 without any of them, or a server that
    only speaks TLS 1.2, is PQS622 (high). When even classical groups get no clear
    answer, pqshift reports nothing rather than guessing. Tested against OpenSSL 3.5
    and Go 1.24 servers; their recorded answers are part of the test suite.
  * Will browsers reject its chain in 2027? On Python 3.13+ pqshift reads the whole
    chain the server sends and applies the P-256 rules below; on older versions it
    reads the server certificate and the issuer's curve from its signature.
* The regulatory timeline in reports includes the 2027 P-256 dates.
* **P-256 CAs in certificate chains (PQS605, PQS606).** Windows stops trusting public
  roots with an ECDSA P-256 key on 23 February 2027, and from 15 March 2027 Chrome and Edge
  reject TLS certificate chains with a P-256 CA key anywhere in them. Leaf keys are not
  affected. pqshift now reports:
  * PQS605 (high): intermediate CA certificates with a P-256 key, and the five public
    P-256 roots (Amazon Root CA 3, GlobalSign ECC Root CA - R4 in two encodings,
    e-Szigno Root CA 2017, Trustwave Global ECC P256), matched by SHA-256 fingerprint.
    The list comes from the Chrome Root Store, Mozilla's CA bundle and Microsoft's
    Trusted Root Program in CCADB. Other self-signed roots are skipped: in a repository
    or on a server they are almost always private CAs, which the browser change leaves
    alone. In a trust store the summary counts the public P-256 roots.
  * PQS606 (medium confidence): a certificate whose issuer is not in the same file but
    has a P-256 key. pqshift reads the issuer's curve from the size of the ECDSA
    signature, so a private P-384 CA that signs with SHA-256 (the OpenSSL default) is not
    reported.

  Certificates that expire before the cutoff are skipped. Chain files such as
  `fullchain.pem` are read as a whole, so the issuer of each certificate is looked up.
  Suggested and reviewed by Michal Napiorkowski (IRONDOTS).
* **`--profile bsi`.** Recommendations per the German BSI's TR-02102 instead of the NIST
  defaults: post-quantum key exchange only as a hybrid, ML-KEM-768 or ML-KEM-1024, and in
  TLS 1.3 the RFC 10024 groups `SecP384r1MLKEM1024` and `SecP256r1MLKEM768`, with
  `X25519MLKEM768` allowed in addition. Also `profile = "bsi"` in `.pqshift.toml`, which
  the GitHub Action picks up. The profile changes advice only: findings, severities and
  baselines stay the same. Reports name the profile. For closed environments it mentions
  the Brainpool curves for TLS 1.3 (RFC 8734), which TR-02102-2 also lists. Suggested and
  reviewed by Michal Napiorkowski (IRONDOTS).
* The RFC 10024 groups (`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X448MLKEM1024`) in code
  now count as post-quantum in use (PQS901), e.g. Go's `tls.SecP384r1MLKEM1024`.
* With `--follow-symlinks`, a link is judged by its first hop. Hash-named links in
  `/etc/ssl/certs` that point to other links there are no longer reported twice.
* **Project settings file.** Put `exclude`, `disable`, `fail-on` and `no-tests` under
  `[pqshift]` in `.pqshift.toml`, and every developer and CI run uses the same settings:

  ```toml
  [pqshift]
  exclude = ["legacy/*"]
  disable = ["PQS501"]
  fail-on = "critical"
  ```

  `scan DIR` reads `DIR/.pqshift.toml`; file lists and subfolders, including the pre-commit
  hook, read the one in the current directory. Flags on the command line win,
  `--include-tests` overrides `no-tests = true`, and `--no-config` ignores the file. A
  symlinked settings file is ignored. In CI the file comes from the branch being scanned,
  so review changes to it like changes to the workflow. Needs Python 3.11+; Python 3.10
  warns and skips it. Contributed in #11, fixes #3.
* The pre-commit hook no longer passes `--fail-on high` (still the default), so a
  `fail-on` in `.pqshift.toml` applies there too.

## 0.3.0

A stress test of 0.2.0 against hostile files, fuzzed keys, large repositories and a labelled
corpus of crypto API calls. It found gaps in coverage and several ways to hang or crash a
scan. All are fixed here. The test suite grew from 94 to 116 tests to keep them fixed.

**Finds more.** A new test corpus (`tests/recall_cases.py`) holds 245 one-line cases from
the APIs people actually call, in all 10 supported languages: 216 that must be reported and
29 look-alikes that must not. 0.2.0 found 158 of the 216 (73%); 0.3.0 finds all of them and
flags none of the look-alikes. New coverage includes:

* Java JCA `KeyFactory`/`KeyPairGenerator.getInstance("RSA" | "EC" | "Ed25519")`,
  BouncyCastle and Nimbus signers, Guava and Commons Codec MD5/SHA-1 helpers.
* OpenSSL 3 `EVP_PKEY_CTX_*` key generation, `EVP_des_*`/`EVP_rc4`, mbedTLS and wolfSSL.
* Rust `rsa`, `ring` and `openssl` crates; .NET `MD5.HashData`/`SHA1.HashData`; Apple
  CommonCrypto and CryptoKit; PHP `openssl_sign` and `hash('md5')`; Ruby `OpenSSL::PKey`;
  CryptoJS ciphers and ECB mode; Node `generateKeyPair('dsa' | 'dh' | 'x25519')`.
* JWT algorithm enums in jjwt, Nimbus, golang-jwt, jsonwebtoken (Rust) and .NET
  `SecurityAlgorithms`.
* Legacy TLS set in code: OpenSSL `SSL_CTX_set_min_proto_version`, `TLSv1_method()`, Ruby
  `ssl_version`, PHP `STREAM_CRYPTO_METHOD_*`, Java `setEnabledProtocols`, Spring
  `enabled-protocols`; TLS group lists in Python `set_ecdh_curve`, OpenSSL
  `SSL_CTX_set1_groups_list` and Java `jdk.tls.namedGroups`.

On the 34-project evaluation corpus this adds 206 production findings, all of them real.
Six false positives are gone: definitions such as `def md5(...)` or `class MD5` are no
longer reported as uses, and a Rust parser that compares PEM marker strings is no longer
reported as a stored private key. `EVP_PKEY_derive` is no longer reported as ECDH, because
OpenSSL also uses it for HKDF.

**Hostile input can no longer hang or crash a scan.** In 0.2.0:

* A FIFO, or a symlink to `/dev/zero`, blocked the scan forever. Only regular files are read
  now, and every read is capped at the file size limit.
* Long lines of spaces after `ssl_ciphers`, a repeated Go `CurvePreferences` block, and a PEM
  `BEGIN` line without an `END` each took over 60 seconds. Line numbers were computed in
  quadratic time. All 14 hostile test files now finish in under a second.
* A generated file with 126,000 MD5 calls used 650 MB of memory. Each rule now reports at most
  200 hits per file (the last one says there are more), and Python files over 500 KB skip the
  AST pass.
* Over 25,000 mutated certificates and keys produce no exception. A search of all 926 patterns
  for catastrophic backtracking found none.
* A corrupt `ssh-rsa AAAA...` line produced a finding with an empty algorithm name; the key
  type inside the blob must now match the type in front of it.

**Safe to show untrusted code.** File names, code snippets and config values come from the
scanned repository and are now neutralised before they reach a report: terminal escape
sequences, Unicode bidi overrides ("Trojan Source") and Markdown/HTML in the Markdown report
(which the GitHub Action writes to the job summary).

**Changed default: symbolic links that leave the scanned folder are not followed.** 0.2.0
followed them, so a link in an untrusted repository (a pull request scanned in CI) could make
it read files elsewhere on the machine. pqshift now says how many links it skipped, and
`--follow-symlinks` scans them, for example in `/etc/ssl/certs`. ripgrep and Semgrep use the
same default. Links within the folder are always skipped, because the file they point to is
scanned anyway; 0.2.0 reported it twice.

**Other fixes**

* UTF-16 files with a byte-order mark (common for Windows-edited C# and PowerShell) were
  skipped as binary; they are decoded now. A UTF-8 BOM is stripped.
* `-o` into a missing folder printed a traceback; it is now a one-line error with exit code 2.
* Markdown output redirected to a file on Windows crashed with `UnicodeEncodeError`.
* Piping into `head` printed a `BrokenPipeError`; Ctrl-C printed a traceback.
* A scan that finds no files now warns instead of reporting a clean result.
* `demos/`, `fuzz/`, `benches/` and `.pod`/`.adoc` documentation count as test or example
  context.

**Speed:** OpenSSL 3.0 (4,633 files) scans in 9 seconds, Kubernetes 1.32 (8,100 files) in 7
seconds and the BouncyCastle sources (2,538 files) in 3 seconds, each under 45 MB of memory.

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
