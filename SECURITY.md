# Security Policy

## Supported versions

CNDS is pre-1.0 and under active development. Security fixes target the latest release and
`main`. Pin a released version for production and track updates.

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Report privately via [GitHub Security Advisories](https://github.com/cloudnative-ds/cnds/security/advisories/new).
Include affected versions, reproduction steps, and the impact. We aim to acknowledge within a
few working days and will coordinate a fix and disclosure with you.

## Security practices

CNDS is designed to minimize the blast radius of the directory it manages:

- **No credentials in the operator.** The operator never stores or uses domain-admin
  credentials and never execs into DCs. Privileged directory operations run in an in-pod agent
  on the DC itself; join and admin secrets are consumed in-pod and never read
  back by the operator.
- **Hardened by default.** NTLM is disabled, authentication is Kerberos-only, SMB signing and
  encryption are enforced, and anonymous enumeration is off.
- **Injection-safe rendering.** Values that reach `named.conf`, `smb.conf`, FreeRADIUS and
  similar configs are validated (IP/host/zone patterns) so no field can inject directives.
- **Signed update catalogs.** The Windows-update server verifies cosign signatures and serves
  fail-closed when signatures are missing or invalid.
- **Scoped RBAC.** The operator's ClusterRole grants only the verbs and resources it needs.

Credentials, kubeconfigs and other secrets must never be committed to this repository.
