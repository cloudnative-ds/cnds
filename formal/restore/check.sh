#!/usr/bin/env bash
# Vérifie la machine à états de restauration avec TLC (model-checking borné, répétable).
# Prérequis : podman + tla2tools.jar dans ce dossier (voir ../README.md).
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
JAR="${TLA2TOOLS:-$DIR/tla2tools.jar}"
IMG="${TLC_IMAGE:-docker.io/library/eclipse-temurin:21-jre}"

run() {
  podman run --rm -v "$DIR":/work:Z -v "$JAR":/tla2tools.jar:Z -w /work "$IMG" \
    java -XX:+UseParallelGC -cp /tla2tools.jar tlc2.TLC "$@"
}

for cfg in fast reclaim refused; do
  echo "== Restore — mode $cfg : Safety doit TENIR + Terminates =="
  run -deadlock -config "Restore_${cfg}.cfg" Restore.tla
  echo
done

echo "== Restore — CONTRÔLE NÉGATIF (raccourci bugué) : Safety doit être VIOLÉ =="
if run -config Restore_Unsafe.cfg Restore.tla; then
  echo "ERREUR : le contrôle négatif aurait dû violer Safety." >&2
  exit 1
else
  echo "OK : TLC a bien trouvé le contre-exemple attendu."
fi
