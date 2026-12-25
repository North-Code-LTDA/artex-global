#!/usr/bin/env bash
# Verifies the pinned/checksummed bounty toolchain metadata, Dockerfile wiring,
# wrapper syntax and offline tests (mock API + fake local CLIs; no network/targets).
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
# Every tool download must reference its checksum variable, and both arch blocks
# must define full 64-hex SHA-256 values for all 7 release artifacts.
for pair in \
  "subfinder:SF_SHA" "httpx:HX_SHA" "katana:KT_SHA" "dnsx:DX_SHA" \
  "nuclei:NC_SHA" "ffuf:FF_SHA" "gau:GA_SHA"; do
  tool="${pair%%:*}"; sha="${pair##*:}"
  grep -Eq "verify_and_(unzip|untar).*\\\"\\\$${sha}\\\".* ${tool}$" "$INSTALLER" \
    || { echo "check-toolchain: $tool is not verified against \$${sha}" >&2; exit 1; }
done
sha_defs="$(grep -cE '^[[:space:]]+[A-Z]{2}_SHA=[0-9a-f]{64}$' "$INSTALLER")"
[ "$sha_defs" -eq 14 ] || { echo "check-toolchain: expected 14 per-arch SHA pins, got $sha_defs" >&2; exit 1; }
grep -Eq '^SQLMAP_SHA=[0-9a-f]{64}$' "$INSTALLER" || { echo "check-toolchain: invalid sqlmap SHA pin" >&2; exit 1; }
grep -q 'echo "${SQLMAP_SHA}  sqlmap.tar.gz" | sha256sum -c -' "$INSTALLER" \
  || { echo "check-toolchain: sqlmap tarball checksum check missing" >&2; exit 1; }

for tool in subfinder httpx katana dnsx nuclei ffuf gau sqlmap waybackurls; do
  require "$tool" "$DOCKERFILE"
  grep -q "$tool" "$WRAPPER" || { echo "check-toolchain: wrapper missing $tool" >&2; exit 1; }
done
require "waybackurls@v0.1.0" "$DOCKERFILE"
require "/opt/artex-tools/bin" "$DOCKERFILE"
require "artex-bounty-tool" "$DOCKERFILE"
require 'PROD_BIN_DIR = "/opt/artex-tools/bin"' "$WRAPPER"
# Local tools must never be installed from latest tags.
if grep -E '(go install|releases/download).*@latest|releases/download/latest' "$DOCKERFILE" "$INSTALLER"; then
  echo "check-toolchain: unpinned tool download found" >&2
  exit 1
fi

bash -n "$INSTALLER"
bash -n scripts/deploy-prod.sh
PYTHONDONTWRITEBYTECODE=1 python3 -c "import ast,sys; [ast.parse(open(f, encoding='utf-8').read(), filename=f) for f in sys.argv[1:]]" "$WRAPPER" scripts/toolchain/test_artex_bounty_tool.py
python3 scripts/toolchain/test_artex_bounty_tool.py
echo "check-toolchain: OK (pins verified per artifact, wrapper tests passed)"
