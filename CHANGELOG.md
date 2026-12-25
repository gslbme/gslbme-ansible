# Changelog

All notable changes are documented here. Format based on [Keep a Changelog](https://keepachangelog.com/), versioning follows [SemVer](https://semver.org/).

## [3.1.0]

### Added
- `geohost`, `geohost_target` and `geohost_commit`: manage geohosts, their targets, and the health checks and alerts attached to them.
  Health checks and alerts are given by name or id. The API can only read them, so create them in the GSLB.me web interface.
- `geohost_info`, `check_info` and `alert_info`: read geohosts with their targets, and the health checks and alerts of the account.
  Credentials in the parameters of health checks and alerts are hidden.
- `examples/geohost_failover.yml`: active-standby between two datacenters.

### Fixed
- `record` and `zone_commit` failed in check mode if the zone did not exist yet, so `--check` could not preview a playbook that also
  creates the zone. They now show a warning and assume that an earlier task creates it.

## [3.0.0]

The collection now uses the GSLB.me REST API 3.0. The version number follows the API version.

### Added
- `zone_stats_info` and `geohost_stats_info`: statistics of one zone or geohost, or of all of them. They need the API 3.0.

### Changed
- The default `api_url` is `https://api.gslb.me/3.0`. The API 2.0 is deprecated. The zone and record modules still work with it if you set `api_url`.
- `zone` returns `needs_commit: false` after modifying a zone, because the API publishes zone modifications immediately (it always did).
- HTTP 403 errors show the API's message (for example "Zone already exists", or a plan limit) instead of "Authentication failed".
- An HTTP 404 that does not come from the API, for example because of a wrong `api_url`, is an error. It used to be treated as a missing zone.

### Fixed
- `record`: values containing `+` or `%` were stored incorrectly on creation, because the API URL-decodes them. This corrupted DKIM keys
  (`+` became a space) and added the record again on every run. Values are now URL-encoded when a record is created. If your playbooks
  contain values that are already URL-encoded, replace them with the plain values.

See [docs/migration.md](docs/migration.md#upgrading-to-collection-30-api-30) for what to check when upgrading.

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
- Bulk record module to reduce API round trips.
