#!/usr/bin/env bash
# P10: installs pinned Node.js (official release tarball + SHA-256) so the
# runtime/browser layer no longer depends on an unpinned NodeSource script.
# Usage: install-node.sh <amd64|arm64> <outdir>   (outdir is a prefix such as /usr/local)
set -euo pipefail

ARCH="${1:-amd64}"
PREFIX="${2:-/usr/local}"
NODE_VER="22.24.0"
case "$ARCH" in
  amd64) NODE_ARCH="x64" ;;
  arm64) NODE_ARCH="arm64" ;;
  *) echo "unsupported arch: $ARCH" >&2; exit 1 ;;
esac
case "$NODE_ARCH" in
  x64) NODE_SHA="d97f6cf3dcda8aac8401ffc168b0e6b6debb387a10816752e40e4bc88de33fa2" ;;
  arm64) NODE_SHA="2c80687029b236cb3db838be270e061391b6cee0bf32ac9aa303a3f15c405152" ;;
esac
FILE="node-v${NODE_VER}-linux-${NODE_ARCH}.tar.xz"
URL="https://nodejs.org/dist/v${NODE_VER}/${FILE}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
curl -fsSL --retry 3 --max-time 180 -o "$TMP/$FILE" "$URL"
echo "${NODE_SHA}  $TMP/$FILE" | sha256sum -c - >/dev/null
mkdir -p "$PREFIX"
tar -xJf "$TMP/$FILE" -C "$PREFIX" --strip-components=1 --no-same-owner
"$PREFIX/bin/node" --version
"$PREFIX/bin/npm" --version
