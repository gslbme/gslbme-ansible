# Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| `TLS certificate validation failed ... set ca_path` | Your network re-signs TLS or the system CA store is stale. Provide the CA bundle with `ca_path`. Do not disable verification. |
| `Authentication failed (HTTP 401)` | Wrong e-mail or API password. The API password can differ from the web password. |
| `Could not reach https://api.gslb.me/2.0: ...` | Network, DNS or proxy problem. GET requests are retried 3 times; writes are not retried. Honour `HTTPS_PROXY` / `NO_PROXY` as usual. |
| `api_url must use https://` | Plain HTTP is refused on purpose. |
| `Record ... is read-only` | The record is managed by GSLB.me and cannot be modified or deleted. |
| Changes do not show up in DNS | You forgot to commit. Add `gslbme.dns.zone_commit` (or `commit: true`). |
| `record` shows `changed` every run | Check the value format matches what the API stores. Run with `-v` and compare `diff`/`created` with `gslbme.dns.zone_info include_records=true`. Please open an issue with the (redacted) values. |
| `Invalid zone name` | Zone names may contain letters, digits, `-`, `_`, `.`, `*`. |
| `fatal ... Zone example.com does not exist` from `zone_commit` | Create the zone first. |
| Unexpected `HTTP 4xx` message | The API's message is included in the error; the `status` and `body` are also in the task result with `-v`. |

Enable more detail with `ansible-playbook -vvv`. Passwords are marked `no_log` and are not printed.
