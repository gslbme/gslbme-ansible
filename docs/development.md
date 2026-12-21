# Development

## Layout

```
plugins/module_utils/gslbme.py   API client + normalisation helpers (shared)
plugins/doc_fragments/gslbme.py  Connection options documented once
plugins/modules/                 zone, record, zone_commit, zone_info, zone_stats_info, geohost_stats_info
tests/unit/                      pytest unit tests (no network)
tests/e2e/                       TLS mock API + end-to-end playbook
examples/                        Ready-to-adapt playbooks
```

Each module keeps its logic in a pure function (`ensure_zone`, `ensure_record`, `commit_zone`,
`zone_info`...) that takes a *client* and a params dict, and `main()` is a thin wrapper. That is why the
unit tests can run the real logic against an in-memory fake (`tests/unit/support/fakes.py`) without
touching Ansible internals.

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
- Statistics (`/statistics/zone/{zone}`, `/statistics/zones`, `/statistics/geohost/{geohost}`, `/statistics/geohosts`) return real numbers,
  booleans and arrays, and omit empty lists. HTTP 503 means the counters are temporarily unavailable.

If the API differs, adjust the client/normalisers and add a unit test with the real payload.

## Releasing

1. Update `version` in `galaxy.yml` and `CHANGELOG.md`.
2. Tag: `git tag v3.0.0 && git push --tags`.
3. The `release` workflow builds the collection, creates a GitHub release, and publishes to Ansible Galaxy
   (requires the `GALAXY_API_KEY` repository secret).

## Adding a module

Reuse `gslbme_argument_spec()` and `extends_documentation_fragment: gslbme.dns.gslbme`, put logic in a pure
function, add the module name to `meta/runtime.yml` `action_groups`, document with `DOCUMENTATION`,
`EXAMPLES`, `RETURN`, and add unit tests plus an e2e step.
