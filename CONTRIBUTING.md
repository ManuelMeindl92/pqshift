# Contributing to pqshift

Thanks for helping the world move to post-quantum cryptography. Every rule you add
helps someone find a forgotten `RSA.generate()` before the 2030 deadline.

## Quick start

```bash
git clone https://github.com/ManuelMeindl92/pqshift && cd pqshift
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest && ruff check .
```

## Adding a detection (the most valuable contribution)

1. Find the matching rule in [`src/pqshift/rules.py`](src/pqshift/rules.py), e.g. `PQS301` for
   ECDH, and add a regex to its `patterns`. Match the **API call**, not the word: prefer
   `\bcreateECDH\s*\(` over `ECDH`.
2. Add a positive case to `CASES` in [`tests/test_source.py`](tests/test_source.py). If the
   pattern could over-match, add a negative case to `test_no_false_positive`.
3. Run `python scripts/gen_rules_doc.py` to refresh `docs/RULES.md`.
4. Open a PR. Mention the library and link to its docs.

New languages: add an extension set at the top of `rules.py` and include it in `CODE`.

## Guidelines

* **Zero runtime dependencies** is a feature. Please don't add one without an issue first.
* Precision beats recall: a noisy scanner gets uninstalled.
* Keep remediation advice concrete and cite NIST/IETF/BSI/ANSSI sources.
* Be kind. See the [Code of Conduct](CODE_OF_CONDUCT.md).

## Releasing (maintainers)

Bump `version` in `pyproject.toml` and `src/pqshift/__init__.py`, update `CHANGELOG.md`,
then tag `vX.Y.Z`. The release workflow publishes to PyPI (trusted publishing) and GHCR.
