#!/usr/bin/env bash
# Vérifie la preuve TLAPS de FSMO : théorème non borné  Spec => []NoSplitBrain.
# Prérequis : podman + TLAPS installé dans $TLAPS_DIR (voir ../README.md).
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
TLAPS_DIR="${TLAPS_DIR:-$HOME/cnds-tlaps}"
IMG="${TLAPS_IMAGE:-docker.io/library/ubuntu:22.04}"

podman run --rm \
  -v "$TLAPS_DIR":/opt/tlaps:Z \
  -v "$DIR":/work:Z -w /work "$IMG" \
  /opt/tlaps/bin/tlapm FSMO_proof.tla
