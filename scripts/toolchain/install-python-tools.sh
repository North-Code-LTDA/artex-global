#!/usr/bin/env bash
# P10: installs the pinned Python security/AD/web toolchain into a venv that
# lives under /opt/artex-tools/bin (hidden by tmpfs in the bounty sandbox).
# Used only at Docker image build time; never executed in production.
set -euo pipefail

OUT_ROOT="${1:-/opt/artex-tools/bin}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REQ="$SCRIPT_DIR/requirements-python.txt"
LOCK="$SCRIPT_DIR/requirements-python.lock.txt"
[ -s "$LOCK" ] || { echo "missing Python hash lock: $LOCK" >&2; exit 1; }
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# GitHub source archives pinned by tag/commit and verified by SHA-256 below.
# netexec 1.6.0 is built from a source archive with a fixed version override
# (the upstream tarball has no .git metadata for poetry-dynamic-versioning).
NETEXEC_VER=1.6.0
NETEXEC_SHA=ab1a463f16ecb2213c55e133672bfffdf3d9c0c113ce9973bd01a10599c27acd
ENUM4LINUX_VER=1.3.10
ENUM4LINUX_SHA=563235acd56278dbcc405e436d78cf29eaa55dc83b11b6c38d46077198f6a427
JWT_TOOL_VER=2.3.0
JWT_TOOL_SHA=0f8c32aa9f67cea4312e5df81d48f72dc5daf57f3cc0ce09d67db78e23fbe451
GRAPHQL_COP_VER=1.9
GRAPHQL_COP_SHA=30b5d473b2c2c9fec563928a3fad3644676a5313833e33203563d9d82c2e2d9e

fetch_verified() { # url sha256 dest
  local url="$1" sha="$2" dest="$3"
  curl -fsSL --retry 3 --max-time 180 -o "$dest" "$url"
  echo "${sha}  ${dest}" | sha256sum -c - >/dev/null
}

fetch_verified "https://codeload.github.com/Pennyw0rth/NetExec/tar.gz/refs/tags/v${NETEXEC_VER}" "$NETEXEC_SHA" "$TMP/netexec.tar.gz"
fetch_verified "https://codeload.github.com/cddmp/enum4linux-ng/tar.gz/refs/tags/v${ENUM4LINUX_VER}" "$ENUM4LINUX_SHA" "$TMP/enum4linux-ng.tar.gz"
fetch_verified "https://codeload.github.com/ticarpi/jwt_tool/tar.gz/refs/tags/v${JWT_TOOL_VER}" "$JWT_TOOL_SHA" "$TMP/jwt_tool.tar.gz"
fetch_verified "https://codeload.github.com/dolevf/graphql-cop/tar.gz/refs/tags/${GRAPHQL_COP_VER}" "$GRAPHQL_COP_SHA" "$TMP/graphql-cop.tar.gz"

mkdir -p "$OUT_ROOT"
VENV="$OUT_ROOT/venv"
python3 -m venv "$VENV"
"$VENV/bin/python" -m pip install \
  --require-hashes --no-deps --no-cache-dir --disable-pip-version-check \
  -r "$LOCK"

# Project packages (dependencies are already provided by the pinned list above).
"$VENV/bin/python" -m pip install --no-cache-dir --disable-pip-version-check --no-deps "$TMP/enum4linux-ng.tar.gz"
POETRY_DYNAMIC_VERSIONING_BYPASS="$NETEXEC_VER" \
  "$VENV/bin/python" -m pip install --no-cache-dir --disable-pip-version-check --no-deps "$TMP/netexec.tar.gz"

# jwt_tool and graphql-cop are standalone scripts; keep their pinned sources
# next to the venv and invoke them with the venv interpreter via wrappers.
mkdir -p "$OUT_ROOT/jwt_tool-src" "$OUT_ROOT/graphql-cop-src"
tar -xzf "$TMP/jwt_tool.tar.gz" -C "$OUT_ROOT/jwt_tool-src" --strip-components=1 --no-same-owner
tar -xzf "$TMP/graphql-cop.tar.gz" -C "$OUT_ROOT/graphql-cop-src" --strip-components=1 --no-same-owner
chmod 0755 "$OUT_ROOT/jwt_tool-src/jwt_tool.py" "$OUT_ROOT/graphql-cop-src/graphql-cop.py"
rm -f "$OUT_ROOT/jwt_tool-src/Dockerfile"

# Expose the venv console scripts through the hidden bin dir (relative symlinks
# remain valid after COPY into /opt/artex-tools/bin).
for name in arjun bloodhound-python certipy enum4linux-ng frida frida-ps impacket-* nxc netexec ldapdomaindump pypykatz smbmap; do
  for src in "$VENV"/bin/$name; do
    [ -e "$src" ] || continue
    base="$(basename "$src")"
    ln -sfn "venv/bin/$base" "$OUT_ROOT/$base"
  done
done

"$VENV/bin/python" -m pip check

# P12 image optimization (done in the builder stage before COPY, so the
# discarded files never enter the final image layer): strip bytecode caches,
# package test suites and pip itself (pip check already ran above; runtime
# tools only need site-packages + console scripts).
find "$VENV" -type d -name __pycache__ -prune -exec rm -rf {} +
find "$VENV" -type f \( -name '*.pyc' -o -name '*.pyo' \) -delete
find "$VENV"/lib/python*/site-packages -type d -name tests -prune -exec rm -rf {} +
rm -rf "$VENV"/lib/python*/site-packages/pip "$VENV"/lib/python*/site-packages/pip-*.dist-info \
       "$VENV"/bin/pip*
echo "installed python toolchain: $(find "$VENV"/bin -maxdepth 1 -type f | wc -l) console scripts"
