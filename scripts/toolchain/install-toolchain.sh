#!/usr/bin/env bash
# Downloads and verifies pinned bug-bounty/recon/network CLI releases into $2
# for arch $1. Every artifact is verified against a hard-coded SHA-256 (from
# upstream release checksums where published, otherwise the pinned artifact)
# before extraction. Used only at Docker image build time.
set -euo pipefail

ARCH="${1:-amd64}"
OUT="${2:-/out}"
case "$ARCH" in
  amd64|arm64) ;;
  *) echo "unsupported arch: $ARCH" >&2; exit 1 ;;
esac
mkdir -p "$OUT" /tmp/pd-dl
cd /tmp/pd-dl

SUBFINDER_VER=2.17.0
HTTPX_VER=1.13.1
KATANA_VER=1.9.0
DNSX_VER=1.3.1
NUCLEI_VER=3.11.1
FFUF_VER=2.1.0
GAU_VER=2.2.4
DALFOX_VER=3.3.0
GOBUSTER_VER=3.8.2
FEROX_VER=2.14.0
CHISEL_VER=1.13.1
LIGOLO_VER=0.9.3

verify_and_unzip() { # url sha256 expected_binary
  local url="$1" sha="$2" name="$3"
  local file="${url##*/}"
  curl -fsSL --retry 3 --max-time 180 -o "$file" "$url"
  echo "${sha}  ${file}" | sha256sum -c - >/dev/null
  unzip -q -o "$file" -d extract
  local found
  found="$(find extract -maxdepth 2 -type f -name "$name" | head -1)"
  [ -n "$found" ] || { echo "binary $name not found in $file" >&2; exit 1; }
  install -m 0755 "$found" "$OUT/$name"
  rm -rf extract "$file"
}

verify_and_untar() { # url sha256 expected_binary
  local url="$1" sha="$2" name="$3"
  local file="${url##*/}"
  curl -fsSL --retry 3 --max-time 180 -o "$file" "$url"
  echo "${sha}  ${file}" | sha256sum -c - >/dev/null
  mkdir -p extract
  tar -xzf "$file" -C extract --no-same-owner
  local found
  found="$(find extract -maxdepth 2 -type f -name "$name" | head -1)"
  [ -n "$found" ] || { echo "binary $name not found in $file" >&2; exit 1; }
  install -m 0755 "$found" "$OUT/$name"
  rm -rf extract "$file"
}

verify_and_untar_rename() { # url sha256 member_name output_name
  local url="$1" sha="$2" member="$3" outname="$4"
  local file="${url##*/}"
  curl -fsSL --retry 3 --max-time 180 -o "$file" "$url"
  echo "${sha}  ${file}" | sha256sum -c - >/dev/null
  mkdir -p extract
  tar -xzf "$file" -C extract --no-same-owner
  local found
  found="$(find extract -maxdepth 2 -type f -name "$member" | head -1)"
  [ -n "$found" ] || { echo "binary $member not found in $file" >&2; exit 1; }
  install -m 0755 "$found" "$OUT/$outname"
  rm -rf extract "$file"
}

verify_and_gunzip() { # url sha256 output_name
  local url="$1" sha="$2" outname="$3"
  local file="${url##*/}"
  curl -fsSL --retry 3 --max-time 180 -o "$file" "$url"
  echo "${sha}  ${file}" | sha256sum -c - >/dev/null
  gzip -dc "$file" > "$OUT/$outname"
  chmod 0755 "$OUT/$outname"
  rm -f "$file"
}
mkdir -p extract

if [ "$ARCH" = "amd64" ]; then
  SF_SHA=a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37
  HX_SHA=04c90929d8b20afec1ba859036beb86277cefa91e48adeff770137c9b37a9866
  KT_SHA=143281b738bfc745469447930529c085ac84122cf5c94ed25ed54542f1a8f59f
  DX_SHA=438b964653056dd51dcfe614b1a16f8bced3cc48a1d27bc07cc6fdf2ef2a9533
  NC_SHA=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
  FF_SHA=fc2c82736c14dcbea4daf3d3cf3878c1c4773008ba45c2bc0fceba7d17b40bb5
  GA_SHA=10e2e248c37cafb0be3f6d2931125296b95cd4186066d596d47fa417237529a9
  DXF_SHA=7b6deb400cda5a100b7a8978e46ef974133df61e9ad1df5ed014c37093037a1c
  GB_SHA=c8a8c6a966eeb011d682a0ef2305a3e3a86b8b3fabe744350c00a766cc0f8021
  FX_SHA=8eab53f2506d26d2a79a394c87e591a6469fd2e3dfc8af3b8c94e3f93f970a0c
  CH_SHA=7bf37f8e577d702eecf8c479d56a8aef14f75a34e46d0c91f5072dca47be4c61
  LGP_SHA=751ba2694dc001ad4c3ea5fba8445cb5c5cc54638f592cf7d073d6aefa8a2a9a
  LGA_SHA=4d764f993075582784005a3abf51f281cdb87a774cb3a794672d09af9481c4b6
else
  SF_SHA=24913d49dddc1d3a5e99a4a7580da5be980959b9415b96f52c4f7f4124392190
  HX_SHA=b31b6dab655705187cd739423125726f569286dbe11f320483e3352fa1a54e91
  KT_SHA=363fcda8823f246bab8a3ede695dd4432c22dfd2a5a958ce653e28e32e2e13db
  DX_SHA=dd657dd1ccee5e137eca2dbad0e97dbd067555f744adb97efcda774f1b2fbde1
  NC_SHA=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07
  FF_SHA=6ae920d09d5202762fca21967a460c6fb88135bdfa806bee4d3d2c430dcedeea
  GA_SHA=c194992df360d3a24e021c6dc5a5a0576cfd769be1d19cccb29adc1d3759637d
  DXF_SHA=2af849a6fbeb28326d6e52d0f3e3684e5afd0b789302d84717aa64fe50d752e5
  GB_SHA=84b175ae5ae770efddb3e675b0e24e56ef0f484a0d751beff0b0629e52c7f4da
  FX_SHA=8b3c30a2baf249963331ac1f9417e44eeadc00774b127e2452786a4f32a9a7ea
  CH_SHA=6b820301588e7ba20929d9305a687cd8a960ba6fd087dcdf4c9616d2c995bc6b
  LGP_SHA=01a5971507d78072b3b1a204bdd80218e547a75e3d5372d1f23bbd12e9e0f6c8
  LGA_SHA=a11cb8d26d97e89626e314799088cd5bbd67844dac990bfa5ad5ee01b9efe682
fi

verify_and_unzip "https://github.com/projectdiscovery/subfinder/releases/download/v${SUBFINDER_VER}/subfinder_${SUBFINDER_VER}_linux_${ARCH}.zip" "$SF_SHA" subfinder
verify_and_unzip "https://github.com/projectdiscovery/httpx/releases/download/v${HTTPX_VER}/httpx_${HTTPX_VER}_linux_${ARCH}.zip" "$HX_SHA" httpx
verify_and_unzip "https://github.com/projectdiscovery/katana/releases/download/v${KATANA_VER}/katana_${KATANA_VER}_linux_${ARCH}.zip" "$KT_SHA" katana
verify_and_unzip "https://github.com/projectdiscovery/dnsx/releases/download/v${DNSX_VER}/dnsx_${DNSX_VER}_linux_${ARCH}.zip" "$DX_SHA" dnsx
verify_and_unzip "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VER}/nuclei_${NUCLEI_VER}_linux_${ARCH}.zip" "$NC_SHA" nuclei
verify_and_untar "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VER}/ffuf_${FFUF_VER}_linux_${ARCH}.tar.gz" "$FF_SHA" ffuf
verify_and_untar "https://github.com/lc/gau/releases/download/v${GAU_VER}/gau_${GAU_VER}_linux_${ARCH}.tar.gz" "$GA_SHA" gau

# P10 web/API/XSS/content-discovery additions.
if [ "$ARCH" = "amd64" ]; then
  DALFOX_ARCH=x86_64
  GOBUSTER_ARCH=x86_64
  FEROX_ARCH=x86_64
else
  DALFOX_ARCH=aarch64
  GOBUSTER_ARCH=arm64
  FEROX_ARCH=aarch64
fi
verify_and_untar "https://github.com/hahwul/dalfox/releases/download/v${DALFOX_VER}/dalfox-v${DALFOX_VER}-linux-${DALFOX_ARCH}.tar.gz" "$DXF_SHA" dalfox
verify_and_untar "https://github.com/OJ/gobuster/releases/download/v${GOBUSTER_VER}/gobuster_Linux_${GOBUSTER_ARCH}.tar.gz" "$GB_SHA" gobuster
verify_and_unzip "https://github.com/epi052/feroxbuster/releases/download/v${FEROX_VER}/${FEROX_ARCH}-linux-feroxbuster.zip" "$FX_SHA" feroxbuster

# P10 pivoting additions.
verify_and_gunzip "https://github.com/jpillora/chisel/releases/download/v${CHISEL_VER}/chisel_${CHISEL_VER}_linux_${ARCH}.gz" "$CH_SHA" chisel
verify_and_untar_rename "https://github.com/nicocha30/ligolo-ng/releases/download/v${LIGOLO_VER}/ligolo-ng_proxy_${LIGOLO_VER}_linux_${ARCH}.tar.gz" "$LGP_SHA" proxy ligolo-proxy
verify_and_untar_rename "https://github.com/nicocha30/ligolo-ng/releases/download/v${LIGOLO_VER}/ligolo-ng_agent_${LIGOLO_VER}_linux_${ARCH}.tar.gz" "$LGA_SHA" agent ligolo-agent

# sqlmap (Python) — pinned source tarball with verified SHA-256.
SQLMAP_VER=1.10.12
SQLMAP_SHA=7a05c99470b7cef521250d7b84b47e52155464555363d3b8cd2986420dbf04fb
curl -fsSL --retry 3 --max-time 180 -o sqlmap.tar.gz "https://github.com/sqlmapproject/sqlmap/archive/refs/tags/${SQLMAP_VER}.tar.gz"
echo "${SQLMAP_SHA}  sqlmap.tar.gz" | sha256sum -c - >/dev/null
rm -rf /opt/sqlmap
mkdir -p /opt/sqlmap
tar -xzf sqlmap.tar.gz -C /opt/sqlmap --strip-components=1 --no-same-owner
# P12 image optimization in builder stage: drop tests/docs/CI metadata before
# the tree is copied into the final image (runtime sqlmap files are unchanged).
rm -rf /opt/sqlmap/tests /opt/sqlmap/doc /opt/sqlmap/.github
ln -sf /opt/sqlmap/sqlmap.py /usr/local/bin/sqlmap
chmod 0755 /opt/sqlmap/sqlmap.py
rm -f sqlmap.tar.gz
cd / && rm -rf /tmp/pd-dl

# waybackurls, qsreplace and kerbrute are built from pinned Go modules in a
# separate builder stage (no official arm64 release for waybackurls/kerbrute).
ls -l "$OUT"
