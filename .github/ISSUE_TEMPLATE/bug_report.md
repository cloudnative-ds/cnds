---
name: Bug Report
about: Report a bug to help us improve
labels: bug
---

## Describe the bug

A clear description of what the bug is.

## Steps to reproduce

1. Applied resource '...'
2. Observed '...'
3. See error

## Expected behavior

What you expected to happen.

## Relevant output

Operator logs, the resource's `status.conditions`, and `kubectl get <kind>/<name> -o yaml`.
Redact secrets.

## Environment

- **CNDS version / image digest:**
- **Kubernetes version:** (`kubectl version`)
- **Install method:** Helm chart / manifests
- **DC image:** standard / mssntp (`spec.image`)
- **Storage class / provisioner:**
- **DNS backend:** Samba internal / bind9
