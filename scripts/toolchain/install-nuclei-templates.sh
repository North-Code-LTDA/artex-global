#!/usr/bin/env bash
# Downloads and verifies the pinned nuclei-templates archive into $1.
# Used only at Docker image build time; never runs inside the sandbox sidecar.
set -euo pipefail
OUT="${1:-/out}"
VER="10.5.4"
SHA="403b5f3f23386ff59f044f374206125f75d8f777af844c53af12e498a8dc88e2"
URL="https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/refs/tags/v${VER}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
curl -fsSL --retry 3 --max-time 180 -o "$TMP/templates.tar.gz" "$URL"
echo "${SHA}  $TMP/templates.tar.gz" | sha256sum -c - >/dev/null
mkdir -p "$OUT"
tar -xzf "$TMP/templates.tar.gz" -C "$OUT" --strip-components=1 --no-same-owner
count="$(find "$OUT" -type f -name '*.yaml' | wc -l)"
[ "$count" -gt 1000 ] || { echo "nuclei templates archive unexpectedly small ($count yaml files)" >&2; exit 1; }
echo "installed nuclei templates v${VER}: ${count} yaml files"
