#!/usr/bin/env bash
# P10: installs the pinned jadx CLI distribution (jar only, no GUI) into
# $1/jadx-dist with SHA-256 verification. Used only at image build time.
set -euo pipefail

OUT="${1:-/out}"
VER="1.5.7"
SHA="1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3"
URL="https://github.com/skylot/jadx/releases/download/v${VER}/jadx-${VER}.zip"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
curl -fsSL --retry 3 --max-time 180 -o "$TMP/jadx.zip" "$URL"
echo "${SHA}  $TMP/jadx.zip" | sha256sum -c - >/dev/null
mkdir -p "$OUT/jadx-dist/lib"
unzip -q -j "$TMP/jadx.zip" "lib/jadx-${VER}-all.jar" -d "$OUT/jadx-dist/lib"
[ -s "$OUT/jadx-dist/lib/jadx-${VER}-all.jar" ] || { echo "jadx jar missing" >&2; exit 1; }
echo "installed jadx v${VER} (CLI jar)"
