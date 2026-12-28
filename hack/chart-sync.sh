#!/usr/bin/env bash
# Régénère les artefacts du chart Helm depuis config/ (CRD et règles RBAC), pour éviter toute dérive.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
make manifests >/dev/null
cp config/crd/bases/*.yaml charts/cnds/crds/
sed -n '/^rules:/,$p' config/rbac/role.yaml > charts/cnds/files/manager-rules.yaml
sed -n '/^rules:/,$p' config/rbac/dc_directory_role.yaml > charts/cnds/files/dc-directory-rules.yaml
echo "chart synchronisé depuis config/"
