# Roadmap

Ideas are tracked as GitHub issues; this is the big picture. Contributions welcome on any item.

## 0.2: precision
- [ ] Python AST mode (resolve `from cryptography... import rsa as r`, key sizes from arguments)
- [ ] Baseline file: only report *new* findings in pull requests
- [ ] `.pqshift.toml` configuration (excludes, disabled rules, severity overrides)
- [ ] Lockfile parsing (`package-lock.json`, `poetry.lock`, `go.sum`, `Cargo.lock`) with versions

## 0.3: network
- [ ] Detect whether a TLS server *offers* X25519MLKEM768 (raw ClientHello, no OpenSSL dependency)
- [ ] SSH endpoint check (`pqshift ssh host`) for KEX and host-key algorithms
- [ ] Scan a list of hosts / a CIDR from a file

## 0.4: ecosystem
- [ ] Kubernetes secrets and cert-manager `Certificate` resources
- [ ] Terraform / CloudFormation (ACM, KMS key specs, load-balancer TLS policies)
- [ ] Java keystores (JKS / PKCS#12) and binaries (OpenSSL symbol imports)
- [ ] VS Code extension powered by the SARIF output

## Ongoing
- [ ] More languages: Elixir, Dart, Scala-specific APIs, Lua
- [ ] Mappings to BSI TR-02102, ANSSI and CNSA 2.0 recommendations per finding
