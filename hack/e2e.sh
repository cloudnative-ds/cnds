#!/usr/bin/env bash
# Harnais e2e (spec §7, adapté par la décision 0001) : cluster de test existant, jamais créé ni détruit.
# Construit les images (fait par make), déploie l'opérateur, lance les suites, retire l'opérateur.
#   E2E_FOCUS=J1   une seule suite      E2E_KEEP=1   conserve opérateur et namespaces
set -euo pipefail
source "$(dirname "$0")/env.sh"
kube_guard
export E2E_API_SERVER E2E_TOOLBOX_IMAGE="$(cat "$ROOT/_build/toolbox.ref")" ALLOWED_NODES
export E2E_ARTIFACTS="$ROOT/_artifacts/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$E2E_ARTIFACTS"
start=$(date +%s)
hack/deploy.sh deploy
run_re='^Test(J[0-9]|Quickstart|GPO|PKI|RADIUS|GMSA|MultiDC)'
[[ -n "${E2E_FOCUS:-}" ]] && run_re="^Test(${E2E_FOCUS})\$"
[[ -n "${E2E_RUN:-}" ]] && run_re="$E2E_RUN"   # filtre go test brut, ex. TestJ1/(ready|ldaps)
rc=0
(cd "$ROOT" && go test -tags e2e ./test/e2e/ -run "$run_re" -v -count=1 -timeout "${E2E_TIMEOUT:-60m}") \
  2>&1 | tee "$E2E_ARTIFACTS/go-test.log" || rc=$?
if [[ "${E2E_KEEP:-0}" != 1 ]]; then hack/deploy.sh undeploy || true; fi
echo "e2e : $(( $(date +%s)-start ))s, code $rc, journal $E2E_ARTIFACTS/go-test.log"
[[ $rc == 0 ]] && rmdir "$E2E_ARTIFACTS" 2>/dev/null || true
grep -q . <(ls -A "$E2E_ARTIFACTS" 2>/dev/null) || true
exit $rc
