# NOTICE

CNDS — Cloud Native Directory Services
Copyright 2026 The CNDS Authors

This product is licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).

## Independence

CNDS is an independent, community-driven project. It is **not maintained by, affiliated
with, or endorsed by** Microsoft Corporation or the Samba Team.

- **Active Directory**, **Windows**, **Windows Server**, **WSUS** and related names are
  trademarks of Microsoft Corporation, used here only for identification and
  interoperability. CNDS implements Microsoft **MS-\*** protocols according to the publicly
  available [Microsoft Open Specifications](https://learn.microsoft.com/openspecs/).
- **Samba** is a trademark of the Software Freedom Conservancy. CNDS builds on Samba as its
  Active Directory implementation; it is not a Samba Team product.

CNDS provides a managed, Kubernetes-native orchestration layer; the directory itself is
served by Samba.

## Third-Party Software

CNDS is built on and ships or depends on, among others:

- [Samba](https://www.samba.org) — GPL-3.0-or-later — the Active Directory Domain Controller
  implementation (built into the DC container images).
- [go-ces](https://github.com/Exonical/go-ces) — a CEP/CES enrollment library (vendored under
  `third_party/go-ces`,).
- [chrony](https://chrony-project.org) — GPL-2.0 — signed MS-SNTP time service (sidecar image).
- [controller-runtime / Kubernetes libraries](https://github.com/kubernetes-sigs/controller-runtime) — Apache-2.0.
- [cosign / sigstore](https://github.com/sigstore/cosign) — Apache-2.0 — update catalog signing.

Each third-party component remains under its own license. See the respective projects and the
module manifests (`go.mod`, container `Containerfile`s) for details.
