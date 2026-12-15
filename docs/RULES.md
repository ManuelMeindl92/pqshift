# pqshift rules

Generated from `src/pqshift/rules.py` by `scripts/gen_rules_doc.py`. Do not edit by hand.

| ID | Severity | Title |
|---|---|---|
| [PQS101](#pqs101) | high | RSA key generation |
| [PQS102](#pqs102) | critical | RSA encryption / key transport (harvest-now-decrypt-later) |
| [PQS103](#pqs103) | high | RSA signatures |
| [PQS104](#pqs104) | medium | RSA / ECDSA based JWT or token signing |
| [PQS201](#pqs201) | high | ECDSA / elliptic-curve keys |
| [PQS202](#pqs202) | high | EdDSA (Ed25519 / Ed448) signatures |
| [PQS203](#pqs203) | high | DSA signatures |
| [PQS301](#pqs301) | critical | ECDH / X25519 key agreement (harvest-now-decrypt-later) |
| [PQS302](#pqs302) | critical | Finite-field Diffie-Hellman (harvest-now-decrypt-later) |
| [PQS401](#pqs401) | high | MD5 hash |
| [PQS402](#pqs402) | medium | SHA-1 hash |
| [PQS403](#pqs403) | high | DES / 3DES / RC4 / Blowfish cipher |
| [PQS404](#pqs404) | medium | ECB block-cipher mode |
| [PQS501](#pqs501) | low | AES-128 (reduced margin under Grover) |
| [PQS601](#pqs601) | high | Certificate with quantum-vulnerable public key |
| [PQS602](#pqs602) | critical | Certificate with weak RSA key (< 2048 bit) |
| [PQS603](#pqs603) | critical | Certificate signed with MD5/SHA-1 |
| [PQS604](#pqs604) | medium | Certificate expires after the 2030 RSA/ECC deprecation date |
| [PQS605](#pqs605) | high | CA certificate with an ECDSA P-256 key (browsers reject from 15 March 2027) |
| [PQS606](#pqs606) | medium | Certificate issued by a P-256 CA (check whether the CA is public) |
| [PQS611](#pqs611) | critical | Private key committed to the repository |
| [PQS612](#pqs612) | high | Quantum-vulnerable key file |
| [PQS621](#pqs621) | high | Legacy TLS protocol enabled (TLS 1.0/1.1, SSLv3) |
| [PQS622](#pqs622) | high | TLS key exchange without post-quantum hybrid group |
| [PQS623](#pqs623) | high | Weak TLS cipher suite enabled |
| [PQS624](#pqs624) | info | Server offers hybrid post-quantum key exchange |
| [PQS631](#pqs631) | high | SSH key exchange without post-quantum hybrid |
| [PQS632](#pqs632) | high | SSH host key / signature uses RSA-SHA1 (ssh-rsa) |
| [PQS701](#pqs701) | info | Crypto library dependency (inventory) |
| [PQS702](#pqs702) | medium | Unmaintained / legacy crypto library |
| [PQS901](#pqs901) | info | Post-quantum algorithm in use |

## PQS101

**RSA key generation** · severity `high`

Move key establishment to ML-KEM (FIPS 203), ideally as a hybrid with the classical scheme (e.g. X25519MLKEM768 in TLS 1.3) during the transition. Plan migration of signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for long-lived roots/firmware. Make the algorithm configurable (crypto-agility) so it can be swapped without a code rewrite.

- Algorithm: RSA
- Quantum threat: `shor`
- Languages: .NET, C/C++, Go, JS/TS, Java/Kotlin, PHP, Python, Ruby, Rust, Swift
- Replace with: ML-KEM-768 (encryption/key transport) or ML-DSA-65 (signatures)
- Reference: https://csrc.nist.gov/pubs/ir/8547/ipd
- Reference: https://csrc.nist.gov/pubs/fips/203/final
- Reference: https://csrc.nist.gov/pubs/fips/204/final

## PQS102

**RSA encryption / key transport (harvest-now-decrypt-later)** · severity `critical`

Data encrypted today with RSA can be recorded and decrypted later ('harvest now, decrypt later'). Move key establishment to ML-KEM (FIPS 203), ideally as a hybrid with the classical scheme (e.g. X25519MLKEM768 in TLS 1.3) during the transition.

- Algorithm: RSA
- Quantum threat: `shor`
- Languages: .NET, C/C++, Go, JS/TS, Java/Kotlin, PHP, Python, Ruby, Rust, Swift
- Replace with: ML-KEM-768 (+ AES-256-GCM) or hybrid X25519MLKEM768
- Reference: https://csrc.nist.gov/pubs/ir/8547/ipd
- Reference: https://csrc.nist.gov/pubs/fips/203/final

## PQS103

**RSA signatures** · severity `high`

Plan migration of signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for long-lived roots/firmware. Make the algorithm configurable (crypto-agility) so it can be swapped without a code rewrite.

- Algorithm: RSA
- Quantum threat: `shor`
- Languages: .NET, C/C++, Go, JS/TS, Java/Kotlin, PHP, Python, Ruby, Rust, Swift
- Replace with: ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205)
- Reference: https://csrc.nist.gov/pubs/ir/8547/ipd
- Reference: https://csrc.nist.gov/pubs/fips/204/final
- Reference: https://csrc.nist.gov/pubs/fips/205/final

## PQS104

**RSA / ECDSA based JWT or token signing** · severity `medium`

Short-lived tokens are lower risk, but the signing keys must be migrated before CRQCs exist. Track the IETF JOSE/COSE ML-DSA drafts and keep the 'alg' configurable.

- Algorithm: RSA/ECDSA (JWT)
- Quantum threat: `shor`
- Languages: .NET, C/C++, Go, JS/TS, Java/Kotlin, PHP, Python, Ruby, Rust, Swift, config
- Replace with: ML-DSA (JOSE/COSE drafts) once supported by your JWT library
- Reference: https://csrc.nist.gov/pubs/ir/8547/ipd
- Reference: https://csrc.nist.gov/pubs/fips/204/final

## PQS201

**ECDSA / elliptic-curve keys** · severity `high`

Plan migration of signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for long-lived roots/firmware. Make the algorithm configurable (crypto-agility) so it can be swapped without a code rewrite.

- Algorithm: ECDSA
- Quantum threat: `shor`
- Languages: .NET, C/C++, Go, JS/TS, Java/Kotlin, PHP, Python, Ruby, Rust, Swift
- Replace with: ML-DSA-65 (FIPS 204)
- Reference: https://csrc.nist.gov/pubs/ir/8547/ipd
- Reference: https://csrc.nist.gov/pubs/fips/204/final

## PQS202

**EdDSA (Ed25519 / Ed448) signatures** · severity `high`

Plan migration of signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for long-lived roots/firmware. Make the algorithm configurable (crypto-agility) so it can be swapped without a code rewrite.

- Algorithm: EdDSA
- Quantum threat: `shor`
- Languages: .NET, C/C++, Go, JS/TS, Java/Kotlin, PHP, Python, Ruby, Rust, Swift
- Replace with: ML-DSA-44/65 (FIPS 204)
- Reference: https://csrc.nist.gov/pubs/ir/8547/ipd
- Reference: https://csrc.nist.gov/pubs/fips/204/final

## PQS203

**DSA signatures** · severity `high`

DSA is withdrawn (FIPS 186-5). Plan migration of signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for long-lived roots/firmware. Make the algorithm configurable (crypto-agility) so it can be swapped without a code rewrite.

- Algorithm: DSA
- Quantum threat: `shor`
- Languages: .NET, C/C++, Go, JS/TS, Java/Kotlin, PHP, Python, Ruby, Rust, Swift
- Replace with: ML-DSA-65 (FIPS 204)
- Reference: https://csrc.nist.gov/pubs/ir/8547/ipd
- Reference: https://csrc.nist.gov/pubs/fips/204/final

## PQS301

**ECDH / X25519 key agreement (harvest-now-decrypt-later)** · severity `critical`

Move key establishment to ML-KEM (FIPS 203), ideally as a hybrid with the classical scheme (e.g. X25519MLKEM768 in TLS 1.3) during the transition.

- Algorithm: ECDH
- Quantum threat: `shor`
- Languages: .NET, C/C++, Go, JS/TS, Java/Kotlin, PHP, Python, Ruby, Rust, Swift
- Replace with: Hybrid X25519MLKEM768 or ML-KEM-768 (FIPS 203)
- Reference: https://csrc.nist.gov/pubs/ir/8547/ipd
- Reference: https://csrc.nist.gov/pubs/fips/203/final

## PQS302

**Finite-field Diffie-Hellman (harvest-now-decrypt-later)** · severity `critical`

Move key establishment to ML-KEM (FIPS 203), ideally as a hybrid with the classical scheme (e.g. X25519MLKEM768 in TLS 1.3) during the transition.

- Algorithm: DH
- Quantum threat: `shor`
- Languages: .NET, C/C++, Go, JS/TS, Java/Kotlin, PHP, Python, Ruby, Rust, Swift
- Replace with: ML-KEM-768 (FIPS 203) or hybrid X25519MLKEM768
- Reference: https://csrc.nist.gov/pubs/ir/8547/ipd
- Reference: https://csrc.nist.gov/pubs/fips/203/final

## PQS401

**MD5 hash** · severity `high`

Replace with SHA-256/SHA-384, SHA-3, or BLAKE2/3. If used for non-security checksums, use hashlib.md5(usedforsecurity=False) or suppress with 'pqshift: ignore'.

- Algorithm: MD5
- Quantum threat: `classical`
- Languages: .NET, C/C++, Go, JS/TS, Java/Kotlin, PHP, Python, Ruby, Rust, Swift
- Replace with: SHA-256 / SHA-3 / BLAKE2
- Reference: https://csrc.nist.gov/pubs/sp/800/131/a/r2/final

## PQS402

**SHA-1 hash** · severity `medium`

Replace with SHA-256/SHA-384, SHA-3, or BLAKE2/3.

- Algorithm: SHA-1
- Quantum threat: `classical`
- Languages: .NET, C/C++, Go, JS/TS, Java/Kotlin, PHP, Python, Ruby, Rust, Swift
- Replace with: SHA-256 / SHA-3
- Reference: https://csrc.nist.gov/pubs/sp/800/131/a/r2/final

## PQS403

**DES / 3DES / RC4 / Blowfish cipher** · severity `high`

Replace with AES-256-GCM or ChaCha20-Poly1305.

- Algorithm: DES/3DES/RC4
- Quantum threat: `classical`
- Languages: .NET, C/C++, Go, JS/TS, Java/Kotlin, PHP, Python, Ruby, Rust, Swift
- Replace with: AES-256-GCM / ChaCha20-Poly1305
- Reference: https://csrc.nist.gov/pubs/sp/800/131/a/r2/final

## PQS404

**ECB block-cipher mode** · severity `medium`

ECB leaks patterns in the plaintext. Use an AEAD mode (AES-GCM).

- Algorithm: ECB mode
- Quantum threat: `classical`
- Languages: .NET, C/C++, Go, JS/TS, Java/Kotlin, PHP, Python, Ruby, Rust, Swift
- Replace with: AES-256-GCM
- Reference: https://csrc.nist.gov/pubs/sp/800/131/a/r2/final

## PQS501

**AES-128 (reduced margin under Grover)** · severity `low`

AES-128 is still considered acceptable by NIST, but CNSA 2.0 and most PQC guidance recommend AES-256 for long-term confidentiality.

- Algorithm: AES-128
- Quantum threat: `grover`
- Languages: .NET, C/C++, Go, JS/TS, Java/Kotlin, PHP, Python, Ruby, Rust, Swift, config
- Replace with: AES-256-GCM
- Reference: https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF

## PQS601

**Certificate with quantum-vulnerable public key** · severity `high`

Plan migration of signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for long-lived roots/firmware. Make the algorithm configurable (crypto-agility) so it can be swapped without a code rewrite.

## PQS602

**Certificate with weak RSA key (< 2048 bit)** · severity `critical`

Reissue with at least RSA-3072 now; plan ML-DSA.

## PQS603

**Certificate signed with MD5/SHA-1** · severity `critical`

Reissue the certificate with a SHA-256+ signature.

## PQS604

**Certificate expires after the 2030 RSA/ECC deprecation date** · severity `medium`

Long-lived certificates using RSA/ECC must be replaced before 2030-2035.

## PQS605

**CA certificate with an ECDSA P-256 key (browsers reject from 15 March 2027)** · severity `high`

Get the certificate reissued under a CA whose key is P-384 or RSA-3072+, and deploy the new chain before 15 March 2027 (23 February 2027 for public roots on Windows). Private, locally trusted CAs are not affected by the browser change.

## PQS606

**Certificate issued by a P-256 CA (check whether the CA is public)** · severity `medium`

Find out whether the issuing CA chains to a public root. If it does, get a certificate from a CA with a P-384 or RSA key before 15 March 2027. Private, locally trusted CAs are not affected.

## PQS611

**Private key committed to the repository** · severity `critical`

Remove the key, rotate it, and purge it from git history.

## PQS612

**Quantum-vulnerable key file** · severity `high`

Move key establishment to ML-KEM (FIPS 203), ideally as a hybrid with the classical scheme (e.g. X25519MLKEM768 in TLS 1.3) during the transition. Plan migration of signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for long-lived roots/firmware. Make the algorithm configurable (crypto-agility) so it can be swapped without a code rewrite.

## PQS621

**Legacy TLS protocol enabled (TLS 1.0/1.1, SSLv3)** · severity `high`

Allow only TLS 1.2 and 1.3; prefer TLS 1.3 which supports hybrid PQ key exchange.

## PQS622

**TLS key exchange without post-quantum hybrid group** · severity `high`

Enable X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, rustls 0.23+).

## PQS623

**Weak TLS cipher suite enabled** · severity `high`

Replace with AES-256-GCM or ChaCha20-Poly1305.

## PQS624

**Server offers hybrid post-quantum key exchange** · severity `info`

No action needed. Clients that support the same group use it automatically.

## PQS631

**SSH key exchange without post-quantum hybrid** · severity `high`

Enable mlkem768x25519-sha256 / sntrup761x25519-sha512 (OpenSSH 9.0+).

## PQS632

**SSH host key / signature uses RSA-SHA1 (ssh-rsa)** · severity `high`

Disable ssh-rsa; use ssh-ed25519 today and plan for PQ signatures.

## PQS701

**Crypto library dependency (inventory)** · severity `info`

Inventory item for your CBOM. Check that the library supports ML-KEM/ML-DSA.

## PQS702

**Unmaintained / legacy crypto library** · severity `medium`

Migrate to a maintained library with PQC support.

## PQS901

**Post-quantum algorithm in use** · severity `info`

No action needed. Prefer hybrid modes until your ecosystem is fully PQC.

- Algorithm: ML-KEM / ML-DSA / SLH-DSA
- Quantum threat: `none`
- Languages: .NET, C/C++, Go, JS/TS, Java/Kotlin, PHP, Python, Ruby, Rust, Swift, config
- Reference: https://csrc.nist.gov/pubs/fips/203/final
- Reference: https://csrc.nist.gov/pubs/fips/204/final
- Reference: https://csrc.nist.gov/pubs/fips/205/final
