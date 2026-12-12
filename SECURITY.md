# Security policy

## Reporting a vulnerability

Please **do not** open a public issue for security problems in pqshift itself
(e.g. a crafted certificate that crashes or hangs the parser).

Use GitHub's private reporting: **Security → Report a vulnerability** on this repository.
You will get an acknowledgement within 7 days.

## Scope

* Crashes, hangs or excessive resource use when scanning untrusted input
* Incorrect results that would cause a user to believe vulnerable crypto is safe
* Supply-chain issues in the release pipeline or GitHub Action

pqshift never executes scanned code and makes network connections only in `pqshift tls`.
