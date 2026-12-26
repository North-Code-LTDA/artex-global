#!/usr/bin/env bash
# P12: deterministic CycloneDX 1.5-style SBOM generator for the ARTEX image.
#
# Usage: generate-sbom.sh [output.json]
# Environment:
#   ROOTFS         filesystem root to inspect (default: /)
#   TOOLCHAIN_DIR  directory with pins/locks/install scripts (default: script dir)
#   DOCKERFILE     Dockerfile used to discover digest-pinned base images
#                  (default: $TOOLCHAIN_DIR/../../Dockerfile)
#   SBOM_OUTPUT    output path when no positional argument is given
#                  (default: $ROOTFS/usr/share/artex/sbom.json)
#   ARTEX_VERSION  optional application/build version recorded in metadata
#   SBOM_STRICT    "1" (default) fails on missing/invalid required metadata;
#                  "0" is intended for fixture/unit tests with partial rootfs.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOTFS="${ROOTFS:-/}"
TOOLCHAIN_DIR="${TOOLCHAIN_DIR:-$SCRIPT_DIR}"
DOCKERFILE="${DOCKERFILE:-$TOOLCHAIN_DIR/../../Dockerfile}"
SBOM_STRICT="${SBOM_STRICT:-1}"
OUTPUT="${1:-${SBOM_OUTPUT:-${ROOTFS%/}/usr/share/artex/sbom.json}}"

exec python3 - "$ROOTFS" "$TOOLCHAIN_DIR" "$DOCKERFILE" "$OUTPUT" "$SBOM_STRICT" "${ARTEX_VERSION:-unknown}" <<'PY'
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import uuid
from pathlib import Path

root_arg, tc_arg, dockerfile_arg, output_arg, strict_arg, app_version = sys.argv[1:7]
ROOT = Path(root_arg or "/")
TC = Path(tc_arg)
DOCKERFILE = Path(dockerfile_arg)
OUTPUT = Path(output_arg)
STRICT = strict_arg != "0"

components = {}


def die(msg):
    print(f"generate-sbom: {msg}", file=sys.stderr)
    raise SystemExit(1)


def warn(msg):
    print(f"generate-sbom: warning: {msg}", file=sys.stderr)


def rpath(*parts):
    return ROOT.joinpath(*parts)


def read_text(path, required=False):
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        if required:
            die(f"required file not readable: {path}")
        return ""


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def norm_py(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def add_component(ctype, name, version, purl=None, hashes=None, properties=None):
    version = str(version or "unknown")
    props = sorted({(str(k), str(v)) for k, v in (properties or [])})
    hs = sorted({(str(h["alg"]), str(h["content"])) for h in (hashes or [])})
    comp = {"type": ctype, "name": name, "version": version}
    if purl:
        comp["purl"] = purl
    if hs:
        comp["hashes"] = [{"alg": alg, "content": content} for alg, content in hs]
    if props:
        comp["properties"] = [{"name": k, "value": v} for k, v in props]
    key = (ctype, name, version, purl or "", tuple(props), tuple(hs))
    components[key] = comp


# ---------------------------------------------------------------------------
# 1. Base images (digest-pinned FROM lines) and operating system
# ---------------------------------------------------------------------------
dockerfile_text = read_text(DOCKERFILE, required=True)
base_images = {}
for m in re.finditer(r"(?mi)^\s*FROM\s+(\S+)(?:\s+AS\s+(\S+))?\s*$", dockerfile_text):
    ref, stage = m.group(1), m.group(2) or ""
    if "@sha256:" not in ref or not re.search(r"@sha256:[0-9a-f]{64}$", ref):
        die(f"base image is not digest-pinned: {ref}")
    image, digest = ref.split("@", 1)
    item = base_images.setdefault(ref, {"image": image, "digest": digest, "stages": []})
    if stage:
        item["stages"].append(stage)

for ref in sorted(base_images):
    item = base_images[ref]
    stages = ",".join(sorted(set(item["stages"])))
    props = [("artex:base-image-ref", ref), ("artex:ecosystem", "container")]
    if stages:
        props.append(("artex:dockerfile-stages", stages))
    add_component("container", item["image"], item["digest"], properties=props)

os_release = {}
for line in read_text(rpath("etc/os-release")).splitlines():
    if "=" in line:
        k, v = line.split("=", 1)
        os_release[k.strip()] = v.strip().strip('"')
if os_release:
    props = [("artex:ecosystem", "os")]
    if os_release.get("PRETTY_NAME"):
        props.append(("artex:pretty-name", os_release["PRETTY_NAME"]))
    add_component(
        "operating-system",
        os_release.get("ID", "linux"),
        os_release.get("VERSION_ID", "unknown"),
        properties=props,
    )

# ---------------------------------------------------------------------------
# 2. Pinned apt top-level packages + installed dpkg versions
# ---------------------------------------------------------------------------
apt_pins = {}
for raw in read_text(TC / "apt-packages.txt").splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    if "=" not in line:
        die(f"unpinned apt package in apt-packages.txt: {line}")
    name, version = line.split("=", 1)
    apt_pins[name] = version

admin_dir = rpath("var/lib/dpkg")
installed_apt = {}
if (admin_dir / "status").is_file():
    try:
        out = subprocess.check_output(
            [
                "dpkg-query",
                f"--admindir={admin_dir}",
                "-W",
                "-f=${Package}\t${Version}\t${Architecture}\t${Status}\n",
            ],
            text=True,
            stderr=subprocess.DEVNULL,
        )
    except (FileNotFoundError, subprocess.CalledProcessError) as exc:
        die(f"dpkg-query failed for {admin_dir}: {exc}")
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) != 4:
            continue
        pkg, ver, arch, status = parts
        if not status.endswith(" installed") and status != "installed":
            continue
        installed_apt[pkg] = (ver, arch)
elif STRICT:
    die(f"dpkg status not found under {admin_dir}")

for pkg in sorted(apt_pins):
    if installed_apt and pkg not in installed_apt:
        if STRICT:
            die(f"pinned apt package not installed: {pkg}={apt_pins[pkg]}")
        warn(f"pinned apt package not present in fixture rootfs: {pkg}")

for pkg in sorted(installed_apt):
    ver, arch = installed_apt[pkg]
    props = [("artex:ecosystem", "apt"), ("artex:architecture", arch or "unknown")]
    if pkg in apt_pins:
        props.append(("artex:pinned-version", apt_pins[pkg]))
        if apt_pins[pkg] != ver:
            props.append(("artex:pin-mismatch", f"installed={ver};pinned={apt_pins[pkg]}"))
            if STRICT:
                warn(f"installed apt {pkg}={ver} differs from pin {apt_pins[pkg]}")
    add_component(
        "library",
        pkg,
        ver,
        purl=f"pkg:deb/debian/{pkg}@{ver}?arch={arch or 'all'}",
        properties=props,
    )

# ---------------------------------------------------------------------------
# 3. Python lock + installed venv packages
# ---------------------------------------------------------------------------
lock_text = read_text(TC / "requirements-python.lock.txt", required=True)
py_lock = []
lines = lock_text.splitlines()
i = 0
while i < len(lines):
    line = lines[i].strip()
    if not line or line.startswith("#"):
        i += 1
        continue
    m = re.fullmatch(r"([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+)\s*\\?", line)
    if not m:
        die(f"invalid Python lock line: {line}")
    pkg, ver = m.group(1), m.group(2)
    hashes = []
    i += 1
    while i < len(lines):
        hline = lines[i].strip()
        hm = re.fullmatch(r"--hash=sha256:([0-9a-f]{64})\s*\\?", hline)
        if not hm:
            die(f"invalid Python lock hash line for {pkg}: {hline}")
        hashes.append(hm.group(1))
        cont = hline.endswith("\\")
        i += 1
        if not cont:
            break
    if not hashes:
        die(f"Python lock package without hashes: {pkg}=={ver}")
    py_lock.append((pkg, ver, hashes))

venv_installed = {}
venv_site = None
venv_root = rpath("opt/artex-tools/bin/venv/lib")
if venv_root.is_dir():
    for site in sorted(venv_root.glob("python*/site-packages")):
        if site.is_dir():
            venv_site = site
            break
if venv_site is not None:
    for dist in sorted(venv_site.glob("*.dist-info")):
        meta = read_text(dist / "METADATA")
        name = ver = ""
        for mline in meta.splitlines():
            if mline.startswith("Name: "):
                name = mline[6:].strip()
            elif mline.startswith("Version: "):
                ver = mline[9:].strip()
            if name and ver:
                break
        if name and ver:
            venv_installed[norm_py(name)] = (name, ver)

py_lock_norm = set()
for pkg, ver, hashes in py_lock:
    n = norm_py(pkg)
    py_lock_norm.add(n)
    props = [("artex:ecosystem", "pypi"), ("artex:lockfile", "requirements-python.lock.txt")]
    if venv_site is not None:
        inst = venv_installed.get(n)
        if inst is None:
            if STRICT:
                die(f"locked Python package missing from venv: {pkg}=={ver}")
            warn(f"locked Python package not found in fixture venv: {pkg}=={ver}")
        elif inst[1] != ver:
            if STRICT:
                die(f"Python venv version mismatch for {pkg}: lock={ver} installed={inst[1]}")
            props.append(("artex:venv-mismatch", inst[1]))
        else:
            props.append(("artex:venv-installed", "true"))
    add_component(
        "library",
        pkg,
        ver,
        purl=f"pkg:pypi/{n}@{ver}",
        hashes=[{"alg": "SHA-256", "content": h} for h in hashes],
        properties=props,
    )

if venv_site is not None:
    for n, (name, ver) in sorted(venv_installed.items()):
        if n in py_lock_norm:
            continue
        add_component(
            "library",
            name,
            ver,
            purl=f"pkg:pypi/{n}@{ver}",
            properties=[("artex:ecosystem", "pypi"), ("artex:source", "venv-source-install")],
        )

# ---------------------------------------------------------------------------
# 4. npm lock (integrities) + Node runtime
# ---------------------------------------------------------------------------
lock_json = json.loads(read_text(TC / "npm/package-lock.json", required=True))
npm_pkgs = lock_json.get("packages", {})
for key in sorted(npm_pkgs):
    if not key:
        continue
    val = npm_pkgs[key]
    if "node_modules/" not in key:
        continue
    name = key.rsplit("node_modules/", 1)[1]
    ver = val.get("version")
    integrity = val.get("integrity", "")
    if not ver:
        die(f"npm lock entry without version: {key}")
    if not re.fullmatch(r"sha512-[A-Za-z0-9+/]+={0,2}", integrity):
        die(f"npm lock entry without sha512 integrity: {key}")
    try:
        digest = base64.b64decode(integrity.split("-", 1)[1], validate=True).hex()
    except Exception as exc:
        die(f"invalid npm integrity for {key}: {exc}")
    purl_name = name.replace("@", "%40")
    add_component(
        "library",
        name,
        ver,
        purl=f"pkg:npm/{purl_name}@{ver}",
        hashes=[{"alg": "SHA-512", "content": digest}],
        properties=[
            ("artex:ecosystem", "npm"),
            ("artex:lockfile", "npm/package-lock.json"),
            ("artex:npm-integrity", integrity),
        ],
    )

node_pins = read_text(TC / "install-node.sh")
m = re.search(r'(?m)^NODE_VER="([^"]+)"', node_pins)
node_ver = m.group(1) if m else "unknown"
node_hashes = []
for m in re.finditer(r'(?m)^\s+(x64|arm64)\)\s+NODE_SHA="([0-9a-f]{64})"', node_pins):
    node_hashes.append({"alg": "SHA-256", "content": m.group(2)})
add_component(
    "application",
    "node",
    node_ver,
    purl=f"pkg:generic/node@{node_ver}",
    hashes=node_hashes,
    properties=[("artex:ecosystem", "node"), ("artex:source", "nodejs.org release tarball")],
)

# Optional package metadata for npm itself (whatever install-node.sh shipped).
npm_pkg_json = rpath("usr/local/lib/node_modules/npm/package.json")
if npm_pkg_json.is_file():
    try:
        npm_meta = json.loads(npm_pkg_json.read_text(encoding="utf-8"))
        if npm_meta.get("version"):
            add_component(
                "library",
                "npm",
                npm_meta["version"],
                purl=f"pkg:npm/npm@{npm_meta['version']}",
                properties=[("artex:ecosystem", "npm"), ("artex:source", "bundled with node")],
            )
    except Exception as exc:
        warn(f"unable to parse {npm_pkg_json}: {exc}")

# ---------------------------------------------------------------------------
# 5. Ruby gems from Gemfile.lock
# ---------------------------------------------------------------------------
gem_lock_text = read_text(TC / "ruby/Gemfile.lock", required=True)
gem_specs = []
for line in gem_lock_text.splitlines():
    m = re.match(r"^    ([A-Za-z0-9_.-]+) \(([^)]+)\)$", line)
    if m:
        gem_specs.append((m.group(1), m.group(2)))
if not any(name == "evil-winrm" and ver == "4.1" for name, ver in gem_specs):
    die("Gemfile.lock missing evil-winrm (4.1)")
gem_versions = {name: ver for name, ver in gem_specs}
for name, ver in sorted(set(gem_specs)):
    add_component(
        "library",
        name,
        ver,
        purl=f"pkg:gem/{name}@{ver}",
        properties=[("artex:ecosystem", "rubygems"), ("artex:lockfile", "ruby/Gemfile.lock")],
    )

# ---------------------------------------------------------------------------
# 6. Toolchain pins, wrappers/binaries with versions and SHA-256
# ---------------------------------------------------------------------------
def parse_assignments(filename):
    text = read_text(TC / filename)
    out = {}
    for m in re.finditer(
        r'(?m)^([A-Z][A-Z0-9_]*)=["\']?([^"\'\s#]+)["\']?\s*(?:#.*)?$', text
    ):
        out[m.group(1)] = m.group(2)
    return out


def parse_docker_go_installs():
    out = {}
    for m in re.finditer(r"go install\s+(\S+?)@(v[0-9A-Za-z._-]+)", dockerfile_text):
        mod, ver = m.group(1), m.group(2)
        out[mod.rstrip("/").rsplit("/", 1)[-1]] = ver
    return out


tool_pins = parse_assignments("install-toolchain.sh")
jadx_pins = parse_assignments("install-jadx.sh")
nuclei_pins = parse_assignments("install-nuclei-templates.sh")
wordlist_pins = parse_assignments("install-wordlists.sh")
py_src_pins = parse_assignments("install-python-tools.sh")
go_versions = parse_docker_go_installs()

pinned_tool_versions = {
    "subfinder": tool_pins.get("SUBFINDER_VER"),
    "httpx": tool_pins.get("HTTPX_VER"),
    "katana": tool_pins.get("KATANA_VER"),
    "dnsx": tool_pins.get("DNSX_VER"),
    "nuclei": tool_pins.get("NUCLEI_VER"),
    "ffuf": tool_pins.get("FFUF_VER"),
    "gau": tool_pins.get("GAU_VER"),
    "dalfox": tool_pins.get("DALFOX_VER"),
    "gobuster": tool_pins.get("GOBUSTER_VER"),
    "feroxbuster": tool_pins.get("FEROX_VER"),
    "chisel": tool_pins.get("CHISEL_VER"),
    "ligolo-proxy": tool_pins.get("LIGOLO_VER"),
    "ligolo-agent": tool_pins.get("LIGOLO_VER"),
    "sqlmap.py": tool_pins.get("SQLMAP_VER"),
    "sqlmap": tool_pins.get("SQLMAP_VER"),
    "jadx": jadx_pins.get("VER"),
    "jwt_tool": py_src_pins.get("JWT_TOOL_VER"),
    "graphql-cop": py_src_pins.get("GRAPHQL_COP_VER"),
    "evil-winrm": gem_versions.get("evil-winrm"),
    "waybackurls": go_versions.get("waybackurls"),
    "qsreplace": go_versions.get("qsreplace"),
    "kerbrute": go_versions.get("kerbrute"),
}

# Raw tool binaries + wrappers under /opt/artex-tools/bin (top-level only).
bin_dir = rpath("opt/artex-tools/bin")
if bin_dir.is_dir():
    for entry in sorted(bin_dir.iterdir(), key=lambda p: p.name):
        if entry.is_symlink() or not entry.is_file():
            continue
        ver = pinned_tool_versions.get(entry.name, "unknown")
        add_component(
            "application" if os.access(entry, os.X_OK) else "file",
            entry.name,
            ver,
            purl=f"pkg:generic/{entry.name}@{ver}" if ver != "unknown" else None,
            hashes=[{"alg": "SHA-256", "content": sha256_file(entry)}],
            properties=[
                ("artex:ecosystem", "toolchain"),
                ("artex:path", f"/opt/artex-tools/bin/{entry.name}"),
            ],
        )

# jadx jar
jadx_dir = rpath("opt/artex-tools/bin/jadx-dist/lib")
if jadx_dir.is_dir():
    for jar in sorted(jadx_dir.glob("*.jar")):
        add_component(
            "application",
            jar.name,
            jadx_pins.get("VER"),
            purl=f"pkg:generic/jadx@{jadx_pins.get('VER', 'unknown')}",
            hashes=[{"alg": "SHA-256", "content": sha256_file(jar)}],
            properties=[
                ("artex:ecosystem", "toolchain"),
                ("artex:path", f"/opt/artex-tools/bin/jadx-dist/lib/{jar.name}"),
            ],
        )

# sqlmap entrypoint
sqlmap_py = rpath("opt/sqlmap/sqlmap.py")
if sqlmap_py.is_file():
    add_component(
        "application",
        "sqlmap",
        tool_pins.get("SQLMAP_VER"),
        purl=f"pkg:generic/sqlmap@{tool_pins.get('SQLMAP_VER', 'unknown')}",
        hashes=[{"alg": "SHA-256", "content": sha256_file(sqlmap_py)}],
        properties=[("artex:ecosystem", "toolchain"), ("artex:path", "/opt/sqlmap/sqlmap.py")],
    )

# Wrapper CLI + artex application binary.
wrapper_cli = rpath("usr/local/bin/artex-bounty-tool")
if wrapper_cli.is_file():
    add_component(
        "application",
        "artex-bounty-tool",
        app_version,
        hashes=[{"alg": "SHA-256", "content": sha256_file(wrapper_cli)}],
        properties=[
            ("artex:ecosystem", "artex"),
            ("artex:path", "/usr/local/bin/artex-bounty-tool"),
        ],
    )

pivot_cli = rpath("usr/local/bin/artex-pivot")
if pivot_cli.is_file():
    add_component(
        "application",
        "artex-pivot",
        app_version,
        hashes=[{"alg": "SHA-256", "content": sha256_file(pivot_cli)}],
        properties=[
            ("artex:ecosystem", "artex"),
            ("artex:path", "/usr/local/bin/artex-pivot"),
        ],
    )

artex_bin = rpath("app/artex")
if artex_bin.is_file():
    add_component(
        "application",
        "artex",
        app_version,
        hashes=[{"alg": "SHA-256", "content": sha256_file(artex_bin)}],
        properties=[("artex:ecosystem", "artex"), ("artex:path", "/app/artex")],
    )

# ---------------------------------------------------------------------------
# 7. Nuclei templates, wordlists and Playwright browser pins
# ---------------------------------------------------------------------------
if nuclei_pins.get("VER"):
    add_component(
        "data",
        "nuclei-templates",
        nuclei_pins["VER"],
        purl=f"pkg:generic/nuclei-templates@{nuclei_pins['VER']}",
        hashes=[{"alg": "SHA-256", "content": nuclei_pins.get("SHA", "")}]
        if re.fullmatch(r"[0-9a-f]{64}", nuclei_pins.get("SHA", ""))
        else [],
        properties=[
            ("artex:source", "github:projectdiscovery/nuclei-templates"),
            ("artex:path", "/opt/nuclei-templates"),
        ],
    )

wordlist_commit = wordlist_pins.get("COMMIT")
if wordlist_commit:
    wordlist_props = [
        ("artex:source", "github:danielmiessler/SecLists"),
        ("artex:path", "/usr/share/artex/wordlists"),
    ]
    wl_text = read_text(TC / "install-wordlists.sh")
    for m in re.finditer(r'(?m)^fetch\s+"([^"]+)"\s+"([^"]+)"\s+"([0-9a-f]{64})"', wl_text):
        wordlist_props.append(
            ("artex:pin-sha256:" + m.group(2), m.group(3) + " " + m.group(1))
        )
    add_component(
        "data",
        "seclists-wordlists",
        wordlist_commit,
        properties=wordlist_props,
    )

wordlists_dir = rpath("usr/share/artex/wordlists")
if wordlists_dir.is_dir():
    for wl in sorted(wordlists_dir.iterdir(), key=lambda p: p.name):
        if wl.is_symlink() or not wl.is_file():
            continue
        add_component(
            "data",
            "wordlist/" + wl.name,
            "pinned",
            hashes=[{"alg": "SHA-256", "content": sha256_file(wl)}],
            properties=[
                ("artex:ecosystem", "wordlists"),
                ("artex:path", f"/usr/share/artex/wordlists/{wl.name}"),
            ],
        )

playwright_dir = rpath("ms-playwright")
if playwright_dir.is_dir():
    for item in sorted(playwright_dir.iterdir(), key=lambda p: p.name):
        if not item.is_dir() or item.name.startswith("."):
            continue
        rev = item.name.rsplit("-", 1)[-1] if "-" in item.name else "unknown"
        main_bin = None
        if item.name.startswith("chromium_headless_shell"):
            cand = sorted(item.glob("chrome-headless-shell-*/chrome-headless-shell"))
            main_bin = cand[0] if cand else None
        elif item.name.startswith("chromium"):
            cand = sorted(item.glob("chrome-linux*/chrome"))
            main_bin = cand[0] if cand else None
        elif item.name.startswith("ffmpeg"):
            cand = sorted(p for p in item.rglob("*") if p.is_file() and p.name == "ffmpeg-linux")
            main_bin = cand[0] if cand else None
        hashes = (
            [{"alg": "SHA-256", "content": sha256_file(main_bin)}] if main_bin else []
        )
        add_component(
            "application",
            item.name,
            rev,
            hashes=hashes,
            properties=[
                ("artex:ecosystem", "playwright-browser"),
                ("artex:path", f"/ms-playwright/{item.name}"),
            ],
        )

# ---------------------------------------------------------------------------
# 8. Deterministic JSON envelope
# ---------------------------------------------------------------------------
sorted_components = sorted(
    components.values(),
    key=lambda c: (
        c["type"],
        c["name"],
        c["version"],
        c.get("purl", ""),
        json.dumps(c, sort_keys=True),
    ),
)
digest_source = json.dumps(
    {"components": sorted_components, "version": app_version},
    sort_keys=True,
    separators=(",", ":"),
    ensure_ascii=False,
).encode("utf-8")
serial = uuid.uuid5(uuid.NAMESPACE_URL, "artex-sbom:" + hashlib.sha256(digest_source).hexdigest())
sbom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "serialNumber": "urn:uuid:" + str(serial),
    "version": 1,
    "metadata": {
        "component": {
            "type": "application",
            "name": "artex",
            "version": app_version,
        },
        "properties": [
            {"name": "artex:generator", "value": "scripts/toolchain/generate-sbom.sh"},
            {"name": "artex:deterministic", "value": "true"},
        ],
    },
    "components": sorted_components,
}

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
tmp = OUTPUT.with_name(OUTPUT.name + ".tmp")
tmp.write_text(json.dumps(sbom, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
os.replace(tmp, OUTPUT)
print(f"generate-sbom: wrote {len(sorted_components)} components to {OUTPUT}")
PY
