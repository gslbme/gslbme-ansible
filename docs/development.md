# Development

## Layout

```
plugins/module_utils/gslbme.py   API client + normalisation helpers (shared)
plugins/doc_fragments/gslbme.py  Connection options documented once
plugins/modules/                 zone, record, zone_commit, zone_info, zone_stats_info,
                                 geohost, geohost_target, geohost_commit, geohost_info,
                                 geohost_stats_info, check_info, alert_info
tests/unit/                      pytest unit tests (no network)
tests/e2e/                       TLS mock API + end-to-end playbooks
examples/                        Ready-to-adapt playbooks
```

Each module keeps its logic in a pure function (`ensure_zone`, `ensure_record`, `commit_zone`,
`zone_info`...) that takes a *client* and a params dict, and `main()` is a thin wrapper. That is why the
unit tests can run the real logic against an in-memory fake (`tests/unit/support/fakes.py`) without
touching Ansible internals. The geohost modules are tested against a fake that replaces only the HTTP call
(`tests/unit/plugins/modules/test_geohost_modules.py`).

## Running the tests

```bash
python -m venv .venv && . .venv/bin/activate
pip install ansible-core pytest yamllint ansible-lint

make test       # unit tests
make e2e        # TLS-enforcing end-to-end test with the local mock API
make lint       # yamllint + ansible-lint on examples
make sanity     # ansible-test sanity (needs the repo under ansible_collections/gslbme/dns)
make build      # builds the collection tarball
```

`make test` and `make e2e` create a temporary `ansible_collections/gslbme/dns` symlink so the
collection imports exactly as it does when installed.

### Trying a playbook against the mock API

The mock keeps everything in memory. It has the health checks `TCP/80`, `TCP/443` and `Web login`, and the alerts
`HTML Mail to support` and `pushover support`.

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" -keyout key.pem -out cert.pem
python3 tests/e2e/mock_api.py --port 8443 --cert cert.pem --key key.pem &

export GSLBME_API_URL=https://localhost:8443/3.0 SSL_CERT_FILE=$PWD/cert.pem
ansible-playbook examples/geohost_failover.yml \
  -e gslbme_username=test@example.com -e gslbme_password=api-password
```

These are the fixed credentials of the mock. Never put real ones on the command line.

## API assumptions

The client was checked against the REST API 3.0 documentation and source code, not against a live account.
These assumptions are all isolated in `plugins/module_utils/gslbme.py`:

- Zone endpoints: `GET/PUT/DELETE /zone/{zone}`, `POST /zone`, `POST /commit/zone/{zone}`; a missing zone returns HTTP 404 with `returncode` 2.
- `PUT /zone/{zone}` publishes the zone, including pending record changes. Record calls need a commit.
- Zone GET returns `{"zone": {name, active, ttl, postmaster, needscommit, ...}}` with string values.
- Record endpoints: `GET/POST/PUT/DELETE /record/{zone}` with `{"records": [...]}` bodies; GET returns the list under `rrset`
  (`extract_records` also tolerates `rrsets.rrset`, `records` and a single object).
- Records carry `id`, `name`, `type`, `value`, `ttl`, `readonly`. Updates and deletes address records by `id`.
- `POST /record/{zone}` URL-decodes each `value`, `PUT` does not. `create_records` encodes accordingly.
- Configuration calls return numbers and booleans as strings, and a one-element list as an object.
- Geohosts: `POST /geohost/{zone}`, `GET/PUT/DELETE /geohost/{geohost}`, `POST /commit/geohost/{geohost}`. Targets:
  `POST /target/{geohost}`, `GET/PUT/DELETE /target/{geohost}/{address}`. `POST` and `PUT` need every field.
- `PUT /target` needs `newname`, the address of the target. An empty one erases the address.
- `GET /geohost` adds up the weights of the targets if the algorithm is `weighted`. `GET /target` returns the weight of the target itself.
- An empty `cdn_cname` is refused, so the client sends `unused.example.com` and reports it as empty.
- The API can answer "Done" to a geohost change or commit that did not take effect, so the modules read the object again.
- `GET /utils/checks` and `GET /utils/alerts` list health checks and alerts. The API cannot create or modify them.
- Statistics (`/statistics/zone/{zone}`, `/statistics/zones`, `/statistics/geohost/{geohost}`, `/statistics/geohosts`) return real numbers,
  booleans and arrays, and omit empty lists. HTTP 503 means the counters are temporarily unavailable.

If the API differs, adjust the client/normalisers and add a unit test with the real payload.

## Releasing

1. Update `version` in `galaxy.yml` and `CHANGELOG.md`.
2. Tag: `git tag v3.1.0 && git push origin v3.1.0`.
3. The `release` workflow builds the collection, creates a GitHub release, and publishes to Ansible Galaxy
   (requires the `GALAXY_API_KEY` repository secret).

## Adding a module

Reuse `gslbme_argument_spec()` and `extends_documentation_fragment: gslbme.dns.gslbme`, put logic in a pure
function, add the module name to `meta/runtime.yml` `action_groups`, document with `DOCUMENTATION`,
`EXAMPLES`, `RETURN`, and add unit tests plus an e2e step.
