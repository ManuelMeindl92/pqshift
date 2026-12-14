# We scanned 34 popular open-source projects for quantum-vulnerable crypto

*December 2026 · pqshift 0.1.1*

Before asking anyone to run [pqshift](../../README.md) on their code, we ran it on code
that a large part of the internet depends on, then checked the results by hand. This post
covers what it found, where the tool was wrong, and what we changed because of it.

## The corpus

All sources were downloaded from the official package registries (PyPI, npm, the Go
module proxy, crates.io, Maven Central) and from Ubuntu 24.04's package archive:

| Ecosystem | Projects |
|---|---|
| Python | Django, Flask, requests, urllib3, paramiko, PyJWT, python-jose, certbot, Twisted, ansible-core, fabric, pycryptodome |
| JavaScript | express, axios, mongodb, @aws-sdk/client-kms, jsonwebtoken, jose, node-forge, ssh2, openpgp, elliptic |
| Go | golang.org/x/crypto, Caddy, MinIO, golang-jwt, go-jose |
| Rust | rustls, russh, jsonwebtoken |
| Java | spring-security-crypto, Tomcat (embed-core), jjwt-impl, nimbus-jose-jwt |
| Configs | Ubuntu 24.04 packages: openssh 9.6p1, nginx 1.24.0, apache2 2.4.58, haproxy 2.8, openssl 3.0.13 |

That is 22,871 files. The slowest single project (Django, ~7,000 files) took about two seconds.

## Post-quantum crypto is already shipping

12 of the 34 projects already contain NIST post-quantum algorithms in production code:

- **TLS:** rustls, Caddy and MinIO list the hybrid group `X25519MLKEM768`.
- **SSH:** golang.org/x/crypto, paramiko, Twisted and russh implement the hybrid key
  exchange `mlkem768x25519-sha256`.
- **Signatures:** Tomcat knows ML-DSA, go-jose has ML-DSA JWS algorithms, and the AWS KMS
  SDK exposes `ML_DSA_44/65/87` key specs.
- **Libraries:** pycryptodome ships ML-KEM, SLH-DSA and hybrid keys.

The building blocks for the migration exist. What most organisations lack is the
list of places where they still need to use them.

## The classical inventory

Counting production code only (tests excluded), the quantum-vulnerable algorithms that
appear most often:

| Algorithm | Projects using it |
|---|---:|
| ECDSA / elliptic-curve keys | 15 |
| ECDH / X25519 key agreement | 10 |
| EdDSA (Ed25519/Ed448) | 10 |
| RSA key generation | 9 |
| RSA encryption / key transport | 6 |

Most of these are protocol libraries that must support RSA and ECC as long as the rest
of the world uses them, so these are not bugs. The list matters to the *users* of these
libraries: every application calling them inherits the same inventory, and the
key-exchange entries (ECDH, X25519, RSA encryption) are the ones exposed to
"harvest now, decrypt later".

Three findings in configuration and legacy code are worth a closer look:

1. **Ubuntu's default `nginx.conf`** sets `ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3`.
   We tested this against Ubuntu 24.04's OpenSSL: it refuses TLS 1.0 and 1.1 at its default
   security level, so on a stock Ubuntu system the line has no effect. It is still a stale
   default that anyone copying the file to another platform would carry along.
2. **certbot's Apache TLS options** pin `Curves X25519:prime256v1:secp384r1`. Once Apache
   runs on an OpenSSL that offers `X25519MLKEM768` by default (3.5 and later), a pinned list
   like this switches hybrid post-quantum key exchange off again.
3. **MD5 for compatibility:** Django still ships MD5-based password hashers for old
   databases, and the MongoDB driver uses MD5 inside SCRAM-SHA-1 authentication. Both exist
   for backwards compatibility, and both are on the list to retire.

## Where the tool was wrong

The first run produced 302 critical and 1,289 high findings. That looked alarming, and
reading through them showed why: **59% of all findings were in test code and fixtures.**
requests alone had six "private key committed" alerts, all of them throwaway test keys
under `tests/certs/`.

We changed pqshift 0.1.1 in four ways:

- Findings in test directories, fixtures and examples are tagged as test context and
  capped at severity LOW; `--no-tests` drops them entirely.
- MD5/SHA-1 calls marked `usedforsecurity=False` are skipped. Django and requests use this
  flag for cache keys and digest auth, and pqshift's own advice recommends it.
- SSH config rules no longer run on source code (one false positive in Twisted).
- Docstring lines such as `:param` and `>>>` are no longer scanned.

After these changes: 92 critical and 464 high findings across the corpus, and requests
went from six critical findings to zero.

To check precision, we drew 40 random critical/high findings from production code and
checked each by hand. In 39 cases the flagged algorithm really is used at that line. The
remaining one is Twisted mentioning TLS 1.1 in order to disable it. Seven of the 40 were in
test material that pqshift does not yet recognise as such (a `caddytest/` folder, Rust
`#[cfg(test)]` modules); those are open as
[#1](https://github.com/ManuelMeindl92/pqshift/issues/1) and
[#2](https://github.com/ManuelMeindl92/pqshift/issues/2).

## Update: pqshift 0.2.0

We fixed #1 and #2 and went further:

- **More test code recognised:** folders such as `caddytest/`, cram tests, Rust
  `#[cfg(test)]` modules and `#[test]` functions, benchmarks, and example keys inside
  documentation.
- **Python is now parsed with the standard `ast` module.** Import aliases are resolved, so
  `pyrsa.encrypt(...)` in python-jose and `dh.DHParameterNumbers(...)` in Twisted's SSH
  transport are found. Neither was caught by the text patterns. Mentions in docstrings no
  longer count: Twisted's `L{x25519.X25519PrivateKey}` in a docstring was a critical
  finding before.
- **Hybrids are recognised.** x/crypto's `ssh/mldsa.go` uses Ed25519 as the classical half
  of an ML-DSA + Ed25519 hybrid. That is the migration done right, so it is now MEDIUM with
  an explanation instead of HIGH.

Re-measured on the same corpus with the released 0.1.1 and with 0.2.0, production
findings rated critical went from 90 to 63, and high from 456 to 384. The AST pass added 17
real findings in production Python code.

We then drew a fresh random sample of 40 critical/high production findings and used a
stricter test: a finding only counts as correct if it is real cryptography **and** in
production code. 38 of 40 passed. The two misses were PyCryptodome's `pct-speedtest.py`,
a benchmark script that is now recognised, and a certificate in urllib3's `dummyserver/`
test helper. Three of the 38 are MD5 used as a checksum (MinIO ETags, Ansible file
comparison, Twisted maildir names): real MD5, but not a security problem. pqshift cannot
see intent, so those need a human decision.

## Update: pqshift 0.3.0

The numbers above measure precision: how many findings are real. For 0.3.0 we measured the
other side, how much real crypto pqshift misses. We wrote down 216 lines of code that call
quantum-vulnerable or broken crypto through the APIs developers use (JCA, OpenSSL 3, Go,
Node, .NET, Rust crates, CryptoKit, PHP, Ruby) plus 29 look-alikes that must not be
flagged. 0.2.0 found 158 of the 216. 0.3.0 finds all of them, and the corpus is now part of
the test suite.

On the same 34 projects, that added 206 production findings, and we went through all of
them. 161 are RS/ES/PS algorithm entries in the JWT libraries themselves (jsonwebtoken,
Nimbus, golang-jwt, jjwt). The rest include ssh2's RC4 and 3DES ciphers and its X25519 key
exchange, `RsaKeyPair` in rustls, and `KeyFactory.getInstance("RSA")` in Spring Security.
Production findings rated high went from 384 to 424. Six old findings were wrong and are
gone: four were definitions rather than uses (Django's `class MD5` and Ansible's own
`def md5(...)` and `def sha1(...)` helpers), and two came from a parser in russh that
compares PEM header strings.

We also tried to break the scanner with FIFOs, symlinks to `/dev/zero`, megabyte-long lines,
unterminated PEM blocks and over 25,000 fuzzed keys. 0.2.0 hung on several of these; 0.3.0
finishes each in under a second.

## Limits

- Python is analysed structurally; other languages are pattern-based. Both find direct API
  use; crypto reached through your own wrappers or dynamic dispatch can be missed.
- Minified JavaScript bundles are skipped on purpose, which is why openpgp.js, a library
  full of RSA and ECC, shows no findings.
- We could not evaluate live TLS endpoints for this post, because the test environment
  routes traffic through a TLS-intercepting gateway.

## Try it

```bash
pipx install pqshift
pqshift scan . --no-tests
```

The rules are plain data in
[`rules.py`](../../src/pqshift/rules.py), and a missing library or language is usually a
five-line pull request. [Open issues](https://github.com/ManuelMeindl92/pqshift/issues)
list what is planned next.
