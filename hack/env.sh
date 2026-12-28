# Environnement commun : à sourcer.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$ROOT/bin:$PATH"
export KUBECONFIG="${HOME}/.kube/remote"            # cluster de test (décision 0001)
export E2E_API_SERVER="https://192.168.0.60:6443"
export E2E_CONTEXT="default"
export IMAGE_REPO="${IMAGE_REPO:-ghcr.io/cloudnative-ds/cnds}"   # décision 0002
# Nœuds autorisés (décision 0003) : jamais workload-4 / workload-5.
# Namespaces surveillés par l'opérateur de test (décision 0013) : un par suite e2e.
export WATCH_NAMESPACES="${WATCH_NAMESPACES:-samba-e2e-j1,samba-e2e-j2,samba-e2e-j3,samba-e2e-j3h,samba-e2e-j5,samba-e2e-qs,samba-e2e-j3external,samba-e2e-gpo,samba-e2e-pki,samba-e2e-pkinit,samba-e2e-radius,samba-e2e-gmsa,samba-e2e-multidc,samba-e2e-restore,samba-corp}"
export ALLOWED_NODES="master-1 master-2 master-3 workload-1 workload-2 workload-3"

# podman de l'hôte depuis la distrobox (décision 0002)
podman() { if command -v podman >/dev/null 2>&1 && [[ "$(type -t podman)" == file ]]; then command podman "$@"; else host-spawn podman "$@"; fi; }

# Garde-fou spec §2, adapté : contexte ET adresse de l'API doivent correspondre.
kube_guard() {
  local ctx srv
  ctx="$(command kubectl config current-context 2>/dev/null || true)"
  srv="$(command kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}' 2>/dev/null || true)"
  if [[ "$ctx" != "$E2E_CONTEXT" || "$srv" != "$E2E_API_SERVER" ]]; then
    echo "garde-fou: contexte '$ctx' / API '$srv' inattendus (attendu $E2E_CONTEXT / $E2E_API_SERVER), arrêt" >&2
    return 1
  fi
}
k() { kube_guard && command kubectl "$@"; }
h() { kube_guard && command helm "$@"; }
