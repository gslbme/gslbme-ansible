# Changelog

All notable changes are documented here. Format based on [Keep a Changelog](https://keepachangelog.com/), versioning follows [SemVer](https://semver.org/).

## [1.0.0]

Complete rewrite of the legacy `library/` modules as the `gslbme.dns` Ansible collection.

### Security
- TLS certificate verification is enabled by default and enforced; `ca_path` supports private CAs. The legacy modules disabled verification, exposing the account e-mail and API password (HTTP Basic) to anyone able to intercept the connection.
- Only `https://` API URLs are accepted.
- Removed `sh.runplaybook`, which passed credentials on the command line.

### Added
- Modules: `zone`, `record`, `zone_commit`, `zone_info`.
- Check mode and `--diff` everywhere; `module_defaults` action group `gslbme`; `GSLBME_USERNAME`, `GSLBME_PASSWORD`, `GSLBME_API_URL` environment fallbacks.
- `record`: `exclusive`, `commit`, read-only record protection, name + type + value identity.
- Retry of idempotent GET requests on transient errors, configurable `timeout`.
- Unit tests, TLS end-to-end test with a mock API, CI, full documentation.

### Changed
- See [docs/migration.md](docs/migration.md) for behavioural changes (record matching, `absent` semantics, zone defaults).

### Removed
- Dependency on `requests` and `asn1crypto`.

### Roadmap
- Geohost management (`geohost`, checks, balancing algorithms).
- Bulk record module to reduce API round trips.
