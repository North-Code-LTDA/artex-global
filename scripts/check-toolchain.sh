#!/usr/bin/env bash
# Verifies the pinned/checksummed toolchain metadata, Dockerfile wiring,
# wrapper syntax and offline tests (mock API; no network/targets).
set -euo pipefail
cd "$(dirname "$0")/.."

INSTALLER="scripts/toolchain/install-toolchain.sh"
WRAPPER="scripts/toolchain/artex-bounty-tool"
DOCKERFILE="Dockerfile"
PY_INSTALLER="scripts/toolchain/install-python-tools.sh"
REQUIREMENTS="scripts/toolchain/requirements-python.txt"
APT_PACKAGES="scripts/toolchain/apt-packages.txt"

require() {
  grep -q -- "$1" "$2" || { echo "check-toolchain: missing '$1' in $2" >&2; exit 1; }
}

for pin in \
  "SUBFINDER_VER=2.17.0" "HTTPX_VER=1.13.1" "KATANA_VER=1.9.0" \
  "DNSX_VER=1.3.1" "NUCLEI_VER=3.11.1" "FFUF_VER=2.1.0" \
  "GAU_VER=2.2.4" "SQLMAP_VER=1.10.12" \
  "DALFOX_VER=3.3.0" "GOBUSTER_VER=3.8.2" "FEROX_VER=2.14.0" \
  "CHISEL_VER=1.13.1" "LIGOLO_VER=0.9.3"; do
  require "$pin" "$INSTALLER"
done
# Every tool download must reference its checksum variable, and both arch blocks
# must define full 64-hex SHA-256 values for all release artifacts.
for pair in \
  "subfinder:SF_SHA" "httpx:HX_SHA" "katana:KT_SHA" "dnsx:DX_SHA" \
  "nuclei:NC_SHA" "ffuf:FF_SHA" "gau:GA_SHA" \
  "dalfox:DXF_SHA" "gobuster:GB_SHA" "feroxbuster:FX_SHA" \
  "chisel:CH_SHA" "ligolo-proxy:LGP_SHA" "ligolo-agent:LGA_SHA"; do
  tool="${pair%%:*}"; sha="${pair##*:}"
  grep -Eq "verify_and_(unzip|untar|untar_rename|gunzip).*\"\\\$${sha}\".* ${tool}( |$)" "$INSTALLER" \
    || { echo "check-toolchain: $tool is not verified against \$${sha}" >&2; exit 1; }
done
sha_defs="$(grep -cE '^[[:space:]]+[A-Z]{2,3}_SHA=[0-9a-f]{64}$' "$INSTALLER")"
[ "$sha_defs" -eq 26 ] || { echo "check-toolchain: expected 26 per-arch SHA pins, got $sha_defs" >&2; exit 1; }
grep -Eq '^SQLMAP_SHA=[0-9a-f]{64}$' "$INSTALLER" || { echo "check-toolchain: invalid sqlmap SHA pin" >&2; exit 1; }
grep -q 'echo "${SQLMAP_SHA}  sqlmap.tar.gz" | sha256sum -c -' "$INSTALLER" \
  || { echo "check-toolchain: sqlmap tarball checksum check missing" >&2; exit 1; }

# Go modules built in the go-builder stage must be version-pinned.
for pin in "waybackurls@v0.1.0" "qsreplace@v0.0.3" "kerbrute@v1.0.3"; do
  require "$pin" "$DOCKERFILE"
done
# Other pinned builders.
require 'NODE_VER="22.24.0"' scripts/toolchain/install-node.sh
[ "$(grep -cE '^[[:space:]]+(x64|arm64)\) NODE_SHA="[0-9a-f]{64}" ;;$' scripts/toolchain/install-node.sh)" -eq 2 ] \
  || { echo "check-toolchain: missing per-arch Node SHA pins" >&2; exit 1; }
require "COMMIT=\"145f1f45ba7bc5fd6b3966d3a79bf95654deb20e\"" scripts/toolchain/install-wordlists.sh
[ "$(grep -cE '^fetch ".*" "[^"]+" "[0-9a-f]{64}"$' scripts/toolchain/install-wordlists.sh)" -eq 12 ] \
  || { echo "check-toolchain: expected 12 pinned SecLists checksums" >&2; exit 1; }
require "VER=\"1.5.7\"" scripts/toolchain/install-jadx.sh
require "sha256sum -c -" scripts/toolchain/install-jadx.sh
for pin in "NETEXEC_VER=1.6.0" "ENUM4LINUX_VER=1.3.10" "JWT_TOOL_VER=2.3.0" "GRAPHQL_COP_VER=1.9"; do
  require "$pin" "$PY_INSTALLER"
done
for sha in ab1a463f16ecb2213c55e133672bfffdf3d9c0c113ce9973bd01a10599c27acd \
           563235acd56278dbcc405e436d78cf29eaa55dc83b11b6c38d46077198f6a427 \
           0f8c32aa9f67cea4312e5df81d48f72dc5daf57f3cc0ce09d67db78e23fbe451 \
           30b5d473b2c2c9fec563928a3fad3644676a5313833e33203563d9d82c2e2d9e; do
  require "$sha" "$PY_INSTALLER"
done
require "POETRY_DYNAMIC_VERSIONING_BYPASS" "$PY_INSTALLER"

# requirements-python.txt: every package exact-pinned, no ranges/URLs.
req_count="$(grep -cvE '^[[:space:]]*(#|$)' "$REQUIREMENTS")"
[ "$req_count" -ge 80 ] || { echo "check-toolchain: requirements-python.txt too small ($req_count)" >&2; exit 1; }
if grep -vE '^[[:space:]]*(#|$)' "$REQUIREMENTS" | grep -vqE '^[A-Za-z0-9_.-]+==[A-Za-z0-9_.+-]+$'; then
  echo "check-toolchain: unpinned Python requirement found" >&2; exit 1
fi
# apt-packages.txt: every package version-pinned.
apt_count="$(grep -cvE '^[[:space:]]*(#|$)' "$APT_PACKAGES")"
[ "$apt_count" -ge 30 ] || { echo "check-toolchain: apt-packages.txt too small ($apt_count)" >&2; exit 1; }
if grep -vE '^[[:space:]]*(#|$)' "$APT_PACKAGES" | grep -vqE '^[A-Za-z0-9_.:+-]+=[A-Za-z0-9_.:+~-]+$'; then
  echo "check-toolchain: unpinned apt package found" >&2; exit 1
fi

# Dockerfile wiring: raw tools/wrappers hidden in /opt/artex-tools/bin,
# SQLmap + nuclei templates + wordlists present; base images digest-pinned.
for tool in subfinder httpx katana dnsx nuclei ffuf gau sqlmap waybackurls \
            dalfox gobuster feroxbuster chisel ligolo-proxy ligolo-agent jadx \
            qsreplace kerbrute jwt_tool graphql-cop evil-winrm; do
  require "$tool" "$DOCKERFILE"
done
for pin in "impacket==0.13.1" "arjun==2.2.7" "bloodhound==1.9.0" \
           "certipy-ad==5.1.0" "ldapdomaindump==0.10.0" "smbmap==1.10.8" \
           "pypykatz==0.6.13" "frida-tools==14.13.2" "pyNfsClient==0.1.5"; do
  require "$pin" "$REQUIREMENTS"
done
require "nxc" "$PY_INSTALLER"
for tool in subfinder httpx katana dnsx nuclei ffuf gau sqlmap waybackurls dalfox arjun; do
  grep -q "$tool" "$WRAPPER" || { echo "check-toolchain: wrapper missing $tool" >&2; exit 1; }
done
require "/opt/artex-tools/bin" "$DOCKERFILE"
require "/opt/sqlmap" "$DOCKERFILE"
if grep -Eq '^ENV PATH=.*(/opt/artex-tools/bin)' "$DOCKERFILE"; then
  echo "check-toolchain: /opt/artex-tools/bin must not be in default image PATH" >&2; exit 1
fi
require "artex-bounty-tool" "$DOCKERFILE"
require "--ignore-scripts" "$DOCKERFILE"
require "evil-winrm -v 4.1" "$DOCKERFILE"
require 'PROD_BIN_DIR = "/opt/artex-tools/bin"' "$WRAPPER"
# Supply-chain note: npm top-level versions are exact and scripts are disabled;
# pip requirements are exact-pinned with --no-deps and pip check; gem
# evil-winrm is pinned by exact version. Full hash/lockfiles are documented as
# a residual in TOOLCHAIN.md (no partial/insecure lockfiles in the repo).
[ "$(grep -cE '^FROM [^ ]+@sha256:[0-9a-f]{64}' "$DOCKERFILE")" -ge 6 ] \
  || { echo "check-toolchain: base images must be digest-pinned" >&2; exit 1; }
# No unpinned downloads/installs.
if grep -E '(go install|releases/download).*@latest|releases/download/latest|@playwright/(mcp|cli)@latest|playwright@latest|setup_20\.x' "$DOCKERFILE" "$INSTALLER" scripts/toolchain/*.sh; then
  echo "check-toolchain: unpinned tool download found" >&2; exit 1
fi
# New wrapper tools must remain explicitly gated by server authorize.
require 'if not resp.get("allowed"):' "$WRAPPER"

for f in "$INSTALLER" scripts/toolchain/*.sh; do bash -n "$f"; done
for f in scripts/toolchain/wrappers/*; do sh -n "$f"; done
bash -n scripts/deploy-prod.sh
PYTHONDONTWRITEBYTECODE=1 python3 -c "import ast,sys; [ast.parse(open(f, encoding='utf-8').read(), filename=f) for f in sys.argv[1:]]" "$WRAPPER" scripts/toolchain/test_artex_bounty_tool.py
test_count="$(grep -c '^    def test_' scripts/toolchain/test_artex_bounty_tool.py)"
[ "$test_count" -ge 14 ] || { echo "check-toolchain: expected >=14 wrapper tests, got $test_count" >&2; exit 1; }
python3 scripts/toolchain/test_artex_bounty_tool.py
echo "check-toolchain: OK (pins verified per artifact, $test_count wrapper tests passed)"
