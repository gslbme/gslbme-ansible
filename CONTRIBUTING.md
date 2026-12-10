# Contributing

Thanks for helping improve `gslbme.dns`!

1. Fork and create a branch.
2. `make test` (unit), `make e2e` (TLS end-to-end) and `make lint` must pass. See [docs/development.md](docs/development.md).
3. Add or update unit tests for every behaviour change, and docs (`DOCUMENTATION`, `EXAMPLES`, `RETURN`, README, CHANGELOG).
4. Open a pull request describing the change and, for API behaviour, the real response that motivated it (redact credentials and account data).

Rules of the road:
- **Never disable TLS verification**, not even "temporarily" in tests (a unit test enforces this).
- Never log or return credentials.
- Keep modules idempotent and check-mode safe.
- By contributing you agree your work is licensed under GPL-3.0-or-later.
