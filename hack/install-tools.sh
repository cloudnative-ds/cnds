#!/usr/bin/env bash
# Installe les outils épinglés dans ./bin, avec vérification sha256 quand l'amont la publie.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/bin"; mkdir -p "$BIN"
source "$ROOT/hack/tools.env"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }
check() { echo "$1  $2" | sha256sum -c --quiet -; }

if [[ ! -x "$BIN/goroot/bin/go" ]] || ! "$BIN/goroot/bin/go" version | grep -q "go$GO_VERSION "; then
  f="go$GO_VERSION.linux-amd64.tar.gz"
  fetch "https://go.dev/dl/$f" "$TMP/$f"
  sum="$(curl -fsSL 'https://go.dev/dl/?mode=json&include=all' | python3 -I -c "import json,sys;print([x['sha256'] for r in json.load(sys.stdin) for x in r['files'] if x['filename']=='$f'][0])")"
  check "$sum" "$TMP/$f"
  rm -rf "$BIN/goroot"; tar -C "$TMP" -xzf "$TMP/$f"; mv "$TMP/go" "$BIN/goroot"
fi

ln -sfn goroot/bin/go "$BIN/go"; ln -sfn goroot/bin/gofmt "$BIN/gofmt"

if [[ ! -x "$BIN/kubectl" ]] || ! "$BIN/kubectl" version --client 2>/dev/null | grep -q "${KUBECTL_VERSION%% *}"; then
  fetch "https://dl.k8s.io/release/$KUBECTL_VERSION/bin/linux/amd64/kubectl" "$TMP/kubectl"
  check "$(curl -fsSL "https://dl.k8s.io/release/$KUBECTL_VERSION/bin/linux/amd64/kubectl.sha256")" "$TMP/kubectl"
  install -m755 "$TMP/kubectl" "$BIN/kubectl"
fi

if [[ ! -x "$BIN/helm" ]] || ! "$BIN/helm" version 2>/dev/null | grep -q "$HELM_VERSION"; then
  f="helm-$HELM_VERSION-linux-amd64.tar.gz"
  fetch "https://get.helm.sh/$f" "$TMP/$f"
  check "$(curl -fsSL "https://get.helm.sh/$f.sha256sum" | awk '{print $1}')" "$TMP/$f"
  tar -C "$TMP" -xzf "$TMP/$f"; install -m755 "$TMP/linux-amd64/helm" "$BIN/helm"
fi

if [[ ! -x "$BIN/kubebuilder" ]] || ! "$BIN/kubebuilder" version 2>/dev/null | grep -q "${KUBEBUILDER_VERSION#v}"; then
  fetch "https://github.com/kubernetes-sigs/kubebuilder/releases/download/$KUBEBUILDER_VERSION/kubebuilder_linux_amd64" "$TMP/kb"
  check "$(curl -fsSL "https://github.com/kubernetes-sigs/kubebuilder/releases/download/$KUBEBUILDER_VERSION/checksums.txt" | awk '$2=="kubebuilder_linux_amd64"{print $1}')" "$TMP/kb"
  install -m755 "$TMP/kb" "$BIN/kubebuilder"
fi

# bin/ contient le toolchain Go : le sortir du module principal
printf "module ignored/bin\n" > "$BIN/go.mod"
echo "outils prêts dans $BIN"
