# CNDS — Cloud Native Directory Services

> **Disclaimer:** CNDS is an independent, community-driven project. It is not maintained by,
> affiliated with, or endorsed by Microsoft or the Samba Team. "Active Directory", "Windows"
> and "WSUS" are trademarks of Microsoft, used for identification and interoperability only;
> CNDS implements Microsoft MS-\* protocols per the public [Open Specifications](https://learn.microsoft.com/openspecs/).
> The directory is served by [Samba](https://www.samba.org). See [NOTICE](NOTICE.md).

CNDS is a Kubernetes operator that runs a **managed Active Directory** on Samba. You declare
domains, users, group policies, file servers, certificate enrollment, RADIUS, Windows updates
and more as Kubernetes resources (`cnds.dev/v1alpha1`); the operator provisions and reconciles
them. It is the orchestration layer — Samba is the AD implementation.

Documentation: **[cnds.dev](https://cnds.dev)**.

## Features

- **Domain controllers** — provision a domain, scale to multiple DCs with automatic FSMO
  distribution and graceful role transfer, hibernate (free compute, keep state), restore.
- **Backup & restore** — online backups to PVC or S3; disaster-recovery restore from any of
  them, fast (new DC name) or reclaiming the original name.
- **Migration & topology** — take over an existing AD forest (Windows or Samba) as a writable
  DC and migrate off it; read-only domain controllers (RODC) for edge sites; cross-forest trusts.
- **Identity** — organizational units, users, groups, gMSA, password/lockout policies (PSO),
  offline domain join (ODJ), Windows LAPS schema.
- **Group Policy** — registry-based GPOs and Group Policy Preferences (drive maps, printers,
  scheduled tasks, …) with item-level targeting, authored into SYSVOL.
- **File servers** — Kerberos SMB member servers joined to a managed or external domain.
- **Certificate enrollment (no AD CS)** — a CEP/CES endpoint issuing machine, user and logon
  (PKINIT, with the KB5014754 strong SID mapping) certificates via Kerberos autoenrollment,
  backed by an **existing Vault/OpenBao PKI** that the operator references (it never deploys
  the PKI); the enrollment endpoint's own TLS certificate comes from cert-manager.
- **RADIUS (802.1X)** — EAP-TLS network access backed by the domain.
- **Federation** — an identity-provider bridge (service-account primitive) toward an external IdP.
- **Windows updates (no WSUS)** — mirror Microsoft Update to an OCI registry or S3, serve the
  MS-WUSP protocol air-gapped with signed catalogs, and approve updates by KB or classification.
- **Hardened by default** — NTLM disabled, Kerberos-only, SMB signing/encryption, an in-pod
  agent so the operator never holds domain admin credentials (see [Security](SECURITY.md)).

## Quick start

> Requires a Kubernetes cluster, [cert-manager](https://cert-manager.io) (or Vault/OpenBao)
> for LDAPS certificates, and a `ReadWriteOnce` block storage class.

```sh
# 1. Install the CRDs and the operator (Helm).
helm install cnds oci://ghcr.io/cloudnative-ds/cnds/cnds -n cnds-system --create-namespace

# 2. Declare a domain.
kubectl apply -f - <<'YAML'
apiVersion: cnds.dev/v1alpha1
kind: SambaDomain
metadata:
  name: corp
  namespace: ad
spec:
  realm: CORP.EXAMPLE.ORG
  netbiosName: CORP
  tls:
    issuerRef: { name: cluster-ca-issuer, kind: ClusterIssuer, group: cert-manager.io }
  storage:
    storageClassName: fast-block
YAML

# 3. Wait for it to become ready (a couple of minutes).
kubectl -n ad wait --for=condition=Ready sambadomain/corp --timeout=5m
```

Clients point their DNS at the domain's service address and join with Kerberos (UPN). See the
[getting-started guide](https://cnds.dev/getting-started/) for a full walkthrough.

## Architecture

CNDS splits reconciliation in two. The **operator** reconciles the infrastructure side of the
`cnds.dev/v1alpha1` resources — Pods, storage, services, certificates and the domain lifecycle.
An **in-pod agent** on each DC reconciles the directory itself — users, OUs, groups, group
policy, DNS records, trusts — over a local privileged socket. The operator never stores or uses
domain-admin credentials or execs into DCs. DCs are plain Pods with their
own PVC and certificate, not a StatefulSet. Components — the DC, file server,
RADIUS, certificate-enrollment and update servers — each ship as their own minimal container
image built from this repository.

## Repository layout

- `api/v1alpha1/` — the CRD Go types. `config/`, `charts/cnds/` — manifests and the Helm chart.
- `cmd/`, `internal/` — the operator, the in-pod agent, and the CEP/CES and Windows-update servers.
- `images/` — the container images (DC, file server, RADIUS, servers). `hack/` — build scripts
  and the Samba DC image recipe. `formal/` — TLA+ specifications (FSMO, restore).

## Contributing

Contributions are welcome. All commits require a [DCO](DCO) sign-off (`git commit -s`). See
[CONTRIBUTING](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE.md).
