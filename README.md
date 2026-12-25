# gslbme.dns, Ansible collection for GSLB.me

[![CI](https://github.com/gslbme/gslbme-ansible/actions/workflows/ci.yml/badge.svg)](https://github.com/gslbme/gslbme-ansible/actions/workflows/ci.yml)
[![License: GPL v3+](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)

Manage [GSLB.me](https://gslb.me) authoritative DNS **zones** and **records**, and load-balanced **geohosts** with their
**targets**, **health checks** and **alerts**, from Ansible. Read zone and geohost **statistics**, through the [GSLB.me REST API 3.0](https://docs.gslb.me/): idempotent, check-mode and
`--diff` aware, and **secure by default**.

## Highlights

- **TLS verification is always on by default.** The API authenticates with HTTP Basic, so an
  unverified connection leaks your account e-mail and API password to anyone able to intercept it.
  The legacy modules disabled verification; see [docs/security.md](docs/security.md). Private CA or
  inspecting proxy? Use `ca_path`, not `validate_certs: false`.
- **Real idempotency.** Records are identified by *name + type + value*, so round-robin A records,
  multiple MX or TXT values coexist, and re-running a play changes nothing.
  `exclusive: true` makes a value the only one of its name and type.
- **Load balancing and failover as code.** Refer to health checks and alerts by name. Every geohost and target
  change is read back, so a change that the API did not save is an error.
- **Explicit commit workflow.** `zone_commit` and `geohost_commit` only commit when there are pending changes.
- **Check mode and diff** on every module, also before the zone exists. Read-only records are never touched.
- **Credentials handled properly:** `no_log`, environment variable fallback, `module_defaults`, Vault friendly.
- **No third-party Python dependencies** (the legacy code needed `requests` and `asn1crypto`).
- Unit tests, a TLS-enforcing end-to-end test, CI, and docs for every module (`ansible-doc`).

## Modules

| Module | Purpose |
| --- | --- |
| `gslbme.dns.zone` | Create, update, delete zones |
| `gslbme.dns.record` | Add, update, remove records (`present`/`absent`, `exclusive`, `commit`) |
| `gslbme.dns.zone_commit` | Publish pending changes (idempotent) |
| `gslbme.dns.zone_info` | Read a zone, its pending-commit flag and optionally its records |
| `gslbme.dns.geohost` | Create, update, delete geohosts: balancing algorithm, TTL, alerts, CDN offload |
| `gslbme.dns.geohost_target` | Add, update, remove the targets of a geohost: health checks, priority, weight |
| `gslbme.dns.geohost_commit` | Publish pending changes of a geohost and its targets (idempotent) |
| `gslbme.dns.geohost_info` | Read one geohost, or all geohosts of a zone, with their targets |
| `gslbme.dns.check_info` | List the health checks of the account |
| `gslbme.dns.alert_info` | List the alerts of the account |
| `gslbme.dns.zone_stats_info` | Read query statistics of one zone or of all zones |
| `gslbme.dns.geohost_stats_info` | Read statistics of one geohost or of all geohosts |

Full option reference: `ansible-doc gslbme.dns.record` (and so on).

## Installation

Requires `ansible-core` >= 2.15 and Python >= 3.9. The modules run on the controller
(`hosts: localhost` / `connection: local`), no agent and no extra libraries.

```bash
ansible-galaxy collection install gslbme.dns
# or straight from Git:
ansible-galaxy collection install git+https://github.com/gslbme/gslbme-ansible.git
```

`requirements.yml`:

```yaml
collections:
  - name: gslbme.dns
```

## Quick start

Keep the API password in Vault ([example](examples/group_vars/all/vault.yml.example)), then:

```yaml
- name: Publish example.com on GSLB.me
  hosts: localhost
  gather_facts: false
  module_defaults:
    group/gslbme.dns.gslbme:            # set credentials once for the whole play
      username: "{{ gslbme_username }}"
      password: "{{ gslbme_password }}"
  tasks:
    - name: Zone
      gslbme.dns.zone:
        zone: example.com
        contact_email: hostmaster@example.com
        ttl: 7200

    - name: Records
      gslbme.dns.record:
        zone: example.com
        name: "{{ item.name }}"
        type: "{{ item.type }}"
        value: "{{ item.value }}"
        ttl: "{{ item.ttl | default(omit) }}"
      loop:
        - { name: www,  type: A,     value: 192.0.2.10 }
        - { name: www,  type: A,     value: 192.0.2.11 }
        - { name: "@",  type: MX,    value: "10 mail.example.com." }
        - { name: mail, type: A,     value: 192.0.2.20 }
        - { name: blog, type: CNAME, value: www.example.com. }

    - name: Make the changes live (no-op when nothing is pending)
      gslbme.dns.zone_commit:
        zone: example.com
```

Preview without changing anything:

```bash
ansible-playbook site.yml --check --diff
```

More in [`examples/`](examples/): a zone only, a record sync, a full zone with Vault, a geohost with failover, and statistics.

### Geohosts, health checks and alerts

A geohost is a name that GSLB.me answers with the best healthy target. This is an active-standby setup
between two datacenters:

```yaml
- name: Geohost that answers with the preferred healthy datacenter
  gslbme.dns.geohost:
    zone: example.com
    name: app
    algorithm: priority
    ttl: 30
    alerts:
      - HTML Mail to support

- name: Datacenters and their health check
  gslbme.dns.geohost_target:
    geohost: app.example.com
    address: "{{ item.address }}"
    priority: "{{ item.priority }}"   # the lowest number is preferred
    checks:
      - TCP/443
  loop:
    - { address: 192.0.2.10, priority: 1 }
    - { address: 198.51.100.10, priority: 2 }

- name: Make the geohost live (no-op when nothing is pending)
  gslbme.dns.geohost_commit:
    geohost: app.example.com
```

The complete playbook is [`examples/geohost_failover.yml`](examples/geohost_failover.yml).

- **Create health checks and alerts in the GSLB.me web interface first.** The API can only read them, so the
  collection attaches existing ones, by name or id. `check_info` and `alert_info` list them.
- A target without health checks is considered down.
- `geohost_commit` publishes a geohost and its targets. `zone_commit` publishes records.
- Georouting rules can only be edited in the web interface.

### Statistics

```yaml
- name: Read the statistics of all zones
  gslbme.dns.zone_stats_info:
  register: stats

- name: Show the queries of each zone
  ansible.builtin.debug:
    msg: "{{ item.zoneName }}: {{ item.totalRequests }}"
  loop: "{{ stats.zones }}"
```

Counters are cumulative numbers and percentages are numbers between 0 and 100. For continuous
monitoring, point Prometheus directly at the API's `/3.0/prometheus/zones` and
`/3.0/prometheus/geohosts` endpoints instead of polling from Ansible. See
[`examples/statistics.yml`](examples/statistics.yml).

### Authentication options

In order of preference: `module_defaults` + Ansible Vault variables, or the environment variables
`GSLBME_USERNAME` / `GSLBME_PASSWORD` (handy in CI secrets), or per-task `username` / `password`.
**Do not** put passwords on the command line (`-e password=...`): they end up in shell history and
process listings. `username` and `password` also accept the legacy names `gslbme_username` and
`gslbme_password`. `GSLBME_API_URL` overrides the endpoint (HTTPS only).

## Typical workflow notes

- Creating, modifying or deleting a **zone** is effective immediately. Modifying a zone also publishes any
  record changes that were pending in it. **Record** changes become active only after a **commit**. Call `zone_commit` once at the end of the play, or use `commit: true` on a
  single `record` task.
- `record` identifies a record by name, type **and value**. To *change* a value, use
  `exclusive: true` with the new value (creates the new one, then removes the old).
- Write record values as they should appear in DNS. The collection does the URL encoding the API needs.
- Names are relative to the zone, `@` is the apex. Host names compare case-insensitively
  and ignoring the trailing dot, so `Host.Example.` and `host.example` are the same.

## Upgrading to 3.0

Version 3.0 of the collection uses the API 3.0 by default (`https://api.gslb.me/3.0`). Most playbooks need
no change. See [what to check](docs/migration.md#upgrading-to-collection-30-api-30), in particular if you set `api_url` or
`GSLBME_API_URL`, or if you URL-encoded record values yourself.

## Migrating from the legacy modules

The old `library/` modules (`gslbme_zone`, `gslbme_record`, `gslbme_zone_commit`) are replaced by this
collection. Parameter aliases keep most playbooks working with a rename of the module. See the
[migration guide](docs/migration.md) for the full list of behavioural changes, including two
**bug fixes in how records were matched** that you should read before upgrading.

## Documentation

- [Security](docs/security.md): threat model, what changed, credential handling, **rotate your API password**
- [Migration guide](docs/migration.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Development & testing](docs/development.md)
- [Changelog](CHANGELOG.md), [Contributing](CONTRIBUTING.md), [Security policy](SECURITY.md)

## Compatibility and status

Developed against the public [REST API 3.0 documentation](https://docs.gslb.me/) and the REST API 3.0
source code. The unit tests and the end-to-end tests run against an in-memory/mock API, so please
report any response-shape differences you meet on a real account (see
[docs/development.md](docs/development.md#api-assumptions)).

## License

Apache License, Version 2.0 — see [LICENSE.md](/LICENSE.md)
