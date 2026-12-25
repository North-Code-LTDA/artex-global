#!/usr/bin/env bash
# Verifies the pinned bounty toolchain metadata, wrapper syntax and offline tests.
set -euo pipefail
cd "$(dirname "$0")/.."

INSTALLER="scripts/toolchain/install-toolchain.sh"
WRAPPER="scripts/toolchain/artex-bounty-tool"
DOCKERFILE="Dockerfile"

require() {
  grep -q -- "$1" "$2" || { echo "check-toolchain: missing '$1' in $2" >&2; exit 1; }
}

for pin in \
  "SUBFINDER_VER=2.17.0" "HTTPX_VER=1.13.1" "KATANA_VER=1.9.0" \
  "DNSX_VER=1.3.1" "NUCLEI_VER=3.11.1" "FFUF_VER=2.1.0" \
  "GAU_VER=2.2.4" "SQLMAP_VER=1.10.12"; do
  require "$pin" "$INSTALLER"
done
# Every downloaded artifact is checksum-verified.
[ "$(grep -c 'sha256sum -c' "$INSTALLER")" -ge 3 ] || { echo "check-toolchain: checksum verification missing" >&2; exit 1; }
for tool in subfinder httpx katana dnsx nuclei ffuf gau sqlmap waybackurls; do
  require "$tool" "$DOCKERFILE"
  grep -q "$tool" "$WRAPPER" || { echo "check-toolchain: wrapper missing $tool" >&2; exit 1; }
done
require "waybackurls@v0.1.0" "$DOCKERFILE"
require "artex-bounty-tool" "$DOCKERFILE"
# Local tools must never be installed from latest tags.
if grep -E '(go install|releases/download).*@latest|releases/download/latest' "$DOCKERFILE" "$INSTALLER"; then
  echo "check-toolchain: unpinned tool download found" >&2
  exit 1
fi

bash -n "$INSTALLER"
bash -n scripts/deploy-prod.sh
python3 -m py_compile "$WRAPPER" scripts/toolchain/test_artex_bounty_tool.py
python3 scripts/toolchain/test_artex_bounty_tool.py
echo "check-toolchain: OK (pins verified, wrapper tests passed)"
