#!/usr/bin/env bash
# usage: hack/deploy.sh deploy|undeploy
# Installe l'opérateur avec le chart Helm (exigence J5), images par digest depuis _build/*.ref,
# namespaces surveillés = WATCH_NAMESPACES, affinité limitée aux nœuds autorisés (décision 0003).
set -euo pipefail
source "$(dirname "$0")/env.sh"
kube_guard
REL=cnds
OPNS=cnds-system
IFS=, read -ra NSS <<<"$WATCH_NAMESPACES"

affinity_json() {
  local vals; vals=$(printf '"%s",' $ALLOWED_NODES); vals=${vals%,}
  printf '{"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"kubernetes.io/hostname","operator":"In","values":[%s]}]}]}}}' "$vals"
}
ns_list() { printf '{%s}' "$WATCH_NAMESPACES"; }

# Garde-fou destructif : undeploy supprime les namespaces surveillés — et donc tout SambaDomain qui
# s'y trouve, avec ses PVC (perte de données si la StorageClass est en reclaim Delete). On REFUSE tant
# qu'un domaine est visible, ET on refuse aussi si on ne peut PAS lister les domaines depuis ce contexte
# (un domaine déployé mais invisible d'ici serait supprimé en silence). FORCE=1 pour outrepasser sciemment.
guard_no_domains() {
  local out rc red="\033[31m" off="\033[0m" ctx
  ctx="$(command kubectl config current-context 2>/dev/null)"
  out="$(command kubectl get sambadomains.cnds.dev -A --no-headers 2>&1)"; rc=$?
  if [[ $rc -ne 0 ]]; then
    printf "${red}⛔ garde-fou undeploy : impossible de lister les SambaDomain depuis ce contexte (%s / %s).\n   Un domaine déployé mais non lisible ici serait SUPPRIMÉ en silence. Arrêt.${off}\n" "$ctx" "$E2E_API_SERVER" >&2
    echo "   (kubectl: $out)" >&2
    [[ "${FORCE:-}" == 1 ]] && { echo "   FORCE=1 : on passe outre." >&2; return 0; }
    return 1
  fi
  if [[ -n "$out" ]]; then
    echo "⛔ garde-fou undeploy : des SambaDomain sont déployés — undeploy les supprimerait (et leurs PVC) :" >&2
    echo "$out" | sed "s/^/     /" >&2
    echo "   Supprime-les explicitement (kubectl delete sambadomain ...) ou relance avec FORCE=1." >&2
    [[ "${FORCE:-}" == 1 ]] && { echo "   FORCE=1 : on passe outre." >&2; return 0; }
    return 1
  fi
  printf "${red}⚠️  aucun SambaDomain visible depuis ce contexte (%s / %s).\n   Si un domaine est déployé mais non lisible ici, undeploy le SUPPRIMERA. Vérifie le contexte.${off}\n" "$ctx" "$E2E_API_SERVER" >&2
}

case "${1:-deploy}" in
  deploy)
    op=$(cat "$ROOT/_build/operator.ref"); dc=$(cat "$ROOT/_build/dc.ref"); fs=$(cat "$ROOT/_build/fileserver.ref"); rad=$(cat "$ROOT/_build/radius.ref")
    lp=$(cat "$ROOT/_build/ldap-proxy.ref" 2>/dev/null || echo "ghcr.io/cloudnative-ds/cnds/ldap-proxy:v0.0.1")
    # Helm n'installe les CRD (dossier crds/) qu'à la première install, jamais sur upgrade : on les
    # applique explicitement pour que les changements de schéma et les nouvelles CRD prennent effet.
    k apply --server-side --force-conflicts -f "$ROOT/charts/cnds/crds/"
    h upgrade --install "$REL" "$ROOT/charts/cnds" -n "$OPNS" --create-namespace --wait --timeout 5m \
      --set image.operator="$op" --set image.dc="$dc" --set image.fileServer="$fs" --set image.radius="$rad" \
      --set image.ldapProxy="$lp" \
      --set image.pullPolicy=IfNotPresent \
      --set directoryResync="${CNDS_DIRECTORY_RESYNC:-5s}" \
      --set watchNamespaces="$(ns_list)" --set createNamespaces="$(ns_list)" \
      --set-json affinity="$(affinity_json)"
    ;;
  undeploy)
    guard_no_domains || { echo "undeploy annulé (garde-fou domaines)." >&2; exit 1; }
    # D'abord les ressources cnds des namespaces surveillés, tant que l'opérateur tourne (finalizers).
    for ns in "${NSS[@]}"; do
      k -n "$ns" delete sambafileservers,sambadomainbackups,sambatrustedcas,sambagrouppolicies,sambausers,sambagroups,sambaorganizationalunits,sambadnsrecords --all --wait=true --timeout=180s 2>/dev/null || true
      k -n "$ns" delete sambadomains --all --wait=true --timeout=300s 2>/dev/null || true
    done
    h uninstall "$REL" -n "$OPNS" --wait 2>/dev/null || true
    for ns in "${NSS[@]}"; do k delete ns "$ns" --wait=false 2>/dev/null || true; done
    k delete ns "$OPNS" --wait=false 2>/dev/null || true
    ;;
  *) echo "usage: $0 deploy|undeploy" >&2; exit 2 ;;
esac
