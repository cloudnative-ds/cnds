#!/usr/bin/env bash
# usage: build-image.sh <dc|toolbox|fileserver|operator> [tag]
# Construit avec le podman de l'hôte, pousse sur $IMAGE_REPO, écrit la référence par digest
# dans _build/<image>.ref (consommée par le harnais et les manifestes).
set -euo pipefail
source "$(dirname "$0")/env.sh"
img=$1; tag=${2:-dev}
ctx="$ROOT/images/$img"; [[ $img == operator || $img == update-server || $img == update-mirror ]] && ctx="$ROOT"
file="$ROOT/images/$img/Containerfile"
mkdir -p "$ROOT/_build"
podman build -q -f "$file" -t "$IMAGE_REPO/$img:$tag" "$ctx" >"$ROOT/_build/$img.build.log" 2>&1 || { tail -30 "$ROOT/_build/$img.build.log"; exit 1; }
podman push -q "$IMAGE_REPO/$img:$tag" --digestfile "$ROOT/_build/$img.digest"
echo "$IMAGE_REPO/$img@$(cat "$ROOT/_build/$img.digest")" | tee "$ROOT/_build/$img.ref"
