# Security policy

## Supported versions
Security fixes are provided for the latest release.

## Reporting a vulnerability
Please **do not open a public issue**. Use GitHub's
[private vulnerability reporting](https://github.com/gslbme/gslbme-ansible/security/advisories/new)
for this repository. Include the affected version, a description and, if possible, a reproduction.
You should receive an acknowledgement within a few days.

## Hardening notes
See [docs/security.md](docs/security.md): TLS verification is on by default, credentials belong in
Ansible Vault or environment variables, and the API password should be rotated if you used the
legacy modules on an untrusted network.
