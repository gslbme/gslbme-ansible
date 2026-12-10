# Migrating from the legacy `library/` modules

## 1. Rename the modules

| Legacy | Collection |
| --- | --- |
| `gslbme_zone` | `gslbme.dns.zone` |
| `gslbme_record` | `gslbme.dns.record` |
| `gslbme_zone_commit` | `gslbme.dns.zone_commit` |

Add the collection to `requirements.yml` (or use `collections:` in the play) and remove `library/`.

## 2. Parameters

Old parameter names keep working as aliases, so this is valid after the rename:

```yaml
gslbme.dns.zone:
  gslbme_username: "{{ gslbme_username }}"   # alias of username
  gslbme_password: "{{ gslbme_password }}"   # alias of password
  zonename: example.com                       # alias of zone
  contactemail: hostmaster@example.com       # alias of contact_email
  vanitydns: false                           # alias of vanity_dns
  enabled: true
```

Preferred new style: set credentials once with `module_defaults` and use the new names.
Also use real YAML instead of the old `key=value` one-liners with `with_items`, and quote nothing
you do not have to.

## 3. Behaviour changes you must know about

1. **TLS verification is enforced.** If the old modules "worked" through a proxy that re-signs TLS,
   they will now fail until you set `ca_path`. See [security](security.md).
2. **Records are matched by name + type + value (the old code matched by name only).**
   *Old:* the first record with the same name was **overwritten** with the new type/value/TTL, and
   `state: absent` deleted whatever record happened to be found first by name, even of another type.
   So you could not have two A records for one name, and deleting `www A` could remove `www TXT`.
   *New:* different values coexist, `absent` only removes what matches. To keep the old
   "this name has exactly this one value" semantics use `exclusive: true`.
3. **Read-only records now cause an error** instead of being silently skipped.
4. **`ttl` is optional on `record`**: defaults to 3600 on creation, and is left alone on existing records if omitted.
5. **Zone `present` only changes what you specify** (the legacy code reset unspecified options to defaults on every run).
6. **True idempotency and check mode:** unchanged zones/records report `ok`, not `changed`.
7. **Commit** is idempotent: `zone_commit` skips when nothing is pending. `record` also has `commit: true`.
8. `state: absent` for a record that does not exist is now a no-op. (The legacy code fell through to its
   "create" branch whenever no record with that name was found, so it **created** the record you asked to remove.)

## 4. Example

Before:

```yaml
- gslbme_record: gslbme_username={{ u }} gslbme_password={{ p }} zonename={{ z }} name={{ item.name }} type={{ item.type }} value={{ item.value }} ttl={{ item.ttl }} state={{ item.state }}
  with_items: "{{ records }}"
```

After:

```yaml
- gslbme.dns.record:
    zone: "{{ z }}"
    name: "{{ item.name }}"
    type: "{{ item.type }}"
    value: "{{ item.value }}"
    ttl: "{{ item.ttl }}"
    state: "{{ item.state | default('present') }}"
  loop: "{{ records }}"
- gslbme.dns.zone_commit:
    zone: "{{ z }}"
```
