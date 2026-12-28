#!/usr/bin/env bash
# Vérifie les specs FSMO avec TLC (model-checking borné, répétable).
# Prérequis : podman + tla2tools.jar dans ce dossier (voir ../README.md).
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
JAR="${TLA2TOOLS:-$DIR/tla2tools.jar}"
IMG="${TLC_IMAGE:-docker.io/library/eclipse-temurin:21-jre}"

run() {
  podman run --rm -v "$DIR":/work:Z -v "$JAR":/tla2tools.jar:Z -w /work "$IMG" \
    java -XX:+UseParallelGC -cp /tla2tools.jar tlc2.TLC "$@"
}

echo "== FSMO — config SÛRE (ADR 0022) : NoSplitBrain doit TENIR =="
run -deadlock -config FSMO_Safe.cfg FSMO.tla

echo
echo "== FSMO — CONTRÔLE NÉGATIF (seize bugué) : NoSplitBrain doit être VIOLÉ =="
if run -config FSMO_Unsafe.cfg FSMO.tla; then
  echo "ERREUR : le contrôle négatif aurait dû trouver un split-brain." >&2
  exit 1
else
  echo "OK : TLC a bien trouvé le contre-exemple attendu."
fi
