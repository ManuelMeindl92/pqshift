# Roadmap

Ideas are tracked as GitHub issues; this is the big picture. Contributions welcome on any item.

## 0.2: precision
- [x] Python AST mode: import aliases resolved (0.2.0). Next: key sizes from arguments
- [x] Baseline file: only report *new* findings in pull requests (0.2.0)
- [x] `.pqshift.toml` project settings: excludes, disabled rules, fail threshold, test code (0.4.0, #11)
- [ ] Lockfile parsing (`package-lock.json`, `poetry.lock`, `go.sum`, `Cargo.lock`) with versions

## 0.3: hardening and coverage
- [x] Labelled recall corpus in the test suite; 216 of 216 real API calls found (0.3.0)
- [x] No hangs or crashes on hostile input: special files, huge lines, fuzzed keys (0.3.0)
- [x] Reports safe from terminal, bidi and Markdown injection (0.3.0)

## 0.4: settings and certificate deadlines
- [x] P-256 CAs in certificate chains, ahead of the Chrome/Edge cutoff on 15 March 2027 (0.4.0)
- [x] `--profile bsi`: BSI TR-02102 recommendations, RFC 10024 hybrid groups (0.4.0)

## Next: network
- [x] Detect which hybrid groups a TLS server accepts (raw ClientHello, no OpenSSL dependency) (0.4.0)
- [ ] STARTTLS for SMTP and IMAP in `pqshift tls`
- [ ] SSH endpoint check (`pqshift ssh host`) for KEX and host-key algorithms
- [ ] Scan a list of hosts / a CIDR from a file

## Then: ecosystem
- [ ] Kubernetes secrets and cert-manager `Certificate` resources
- [ ] Terraform / CloudFormation (ACM, KMS key specs, load-balancer TLS policies)
- [ ] Java keystores (JKS / PKCS#12) and binaries (OpenSSL symbol imports)
- [ ] VS Code extension powered by the SARIF output

## Ongoing
- [ ] More languages: Elixir, Dart, Scala-specific APIs, Lua
- [ ] More profiles: ANSSI and CNSA 2.0 (BSI TR-02102 done in 0.4.0)
