# Security

## What was wrong in the legacy modules

Every legacy module called the API with `validate_certs=False`. The GSLB.me API authenticates each
request with an HTTP **Basic** header (`Authorization: Basic base64(email:api-password)`). With
certificate verification disabled, any attacker who can intercept the connection to `api.gslb.me`
(hostile Wi-Fi, a compromised router or proxy, DNS or BGP hijack, a malicious CI network) can present
*any* certificate, read that header, and obtain the account e-mail and API password, which also
allows them to rewrite your DNS.

Related weaknesses fixed at the same time:

| Legacy | Now |
| --- | --- |
| `validate_certs=False` hard-coded (the `validate_certs` argument was ignored) | Verification on by default, `ca_path` for private CAs, regression test guards it |
| `sh.runplaybook` passed credentials via `--extra-vars` on the command line | Vault / environment variables / `module_defaults`; no script ships credentials |
| No guard against non-TLS endpoints | `api_url` must be `https://` |
| Error output could echo raw HTTP bodies | Only the API's message is surfaced, never credentials; `no_log` on the password |
| Dependency on `requests` and a private `asn1crypto._ffi` import | Standard Ansible `open_url` only |

## What to do now

1. **Rotate your GSLB.me API password** (web GUI -> account settings) if you ever ran the legacy
   modules from an untrusted network, a shared CI runner, or anywhere traffic could be observed.
   The API password is separate from the web password once changed in the GUI.
2. Install this collection and delete the old `library/` directory.
3. Move credentials into Ansible Vault or your CI secret store.

## Credential handling

- Preferred: `module_defaults` with Vault-encrypted variables:
  `ansible-vault create group_vars/all/vault.yml`
- Alternative: export `GSLBME_USERNAME` and `GSLBME_PASSWORD` from your secret manager.
- Never pass passwords with `-e` on the command line, and avoid committing them to Git.
- Use a dedicated GSLB.me account/credentials for automation where possible.
- Output uses `no_log` for the password; keep `ANSIBLE_DEBUG` and `-vvvv` off in shared logs anyway.

## TLS options

| Situation | Setting |
| --- | --- |
| Normal | nothing, defaults are secure |
| Corporate TLS-inspecting proxy / private CA | `ca_path: /path/to/ca-bundle.pem` |
| Testing against a mock | point `api_url` at your mock and trust its cert with `ca_path` |

`validate_certs: false` still exists for completeness (and for throw-away local labs) but is **not
recommended**; it reintroduces the vulnerability described above.

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md).
