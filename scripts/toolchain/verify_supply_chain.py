#!/usr/bin/env python3
"""P12 supply-chain verification (Python/npm/Ruby locks + deterministic SBOM).

Invoked by scripts/check-toolchain.sh; offline except for local subprocesses.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TC = ROOT / "scripts/toolchain"


def fail(msg: str) -> None:
    print(f"verify_supply_chain: {msg}", file=sys.stderr)
    raise SystemExit(1)


def read(rel: str) -> str:
    path = ROOT / rel
    if not path.is_file():
        fail(f"missing required file: {rel}")
    return path.read_text(encoding="utf-8")


def require(needle: str, haystack: str, where: str) -> None:
    if needle not in haystack:
        fail(f"missing {needle!r} in {where}")


# ---------------------------------------------------------------------------
# 1. Python hash lock: full coverage, exact versions, valid hashes, sorted.
# ---------------------------------------------------------------------------
reqs = []
for raw in read("scripts/toolchain/requirements-python.txt").splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    m = re.fullmatch(r"([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+)", line)
    if not m:
        fail(f"unpinned/invalid Python requirement: {line!r}")
    reqs.append((m.group(1), m.group(2)))

lock_lines = read("scripts/toolchain/requirements-python.lock.txt").splitlines()
lock_entries = []
i = 0
while i < len(lock_lines):
    line = lock_lines[i].strip()
    if not line or line.startswith("#"):
        i += 1
        continue
    m = re.fullmatch(r"([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+)\s*\\?", line)
    if not m:
        fail(f"invalid lock entry line: {line!r}")
    name, ver = m.group(1), m.group(2)
    hashes = []
    i += 1
    while True:
        if i >= len(lock_lines):
            fail(f"truncated lock hash block for {name}=={ver}")
        hline = lock_lines[i].strip()
        hm = re.fullmatch(r"--hash=sha256:([0-9a-f]{64})\s*\\?", hline)
        if not hm:
            fail(f"invalid hash line for {name}=={ver}: {hline!r}")
        hashes.append(hm.group(1))
        i += 1
        if not hline.endswith("\\"):
            break
    if not hashes:
        fail(f"lock entry without hashes: {name}=={ver}")
    if hashes != sorted(set(hashes)):
        fail(f"lock hashes not unique/sorted for {name}=={ver}")
    lock_entries.append((name, ver, hashes))

if len(lock_entries) != len(reqs):
    fail(f"Python lock entry count {len(lock_entries)} != requirements {len(reqs)}")
for (rn, rv), (ln, lv, hashes) in zip(reqs, lock_entries):
    if (rn, rv) != (ln, lv):
        fail(f"Python lock mismatch/coverage: requirements={rn}=={rv} lock={ln}=={lv}")
total_hashes = sum(len(h) for _, _, h in lock_entries)
if total_hashes < len(reqs) * 2 or total_hashes < 500:
    fail(f"Python lock looks too small ({total_hashes} hashes for {len(reqs)} packages)")

# ---------------------------------------------------------------------------
# 2. npm lockfile: exact direct pins, all entries with registry integrity.
# ---------------------------------------------------------------------------
npm_pkg = json.loads(read("scripts/toolchain/npm/package.json"))
expected_npm = {
    "playwright": "1.66.1",
    "@playwright/mcp": "0.0.88",
    "@playwright/cli": "0.1.27",
}
if npm_pkg.get("dependencies") != expected_npm:
    fail(f"npm package.json dependencies mismatch: {npm_pkg.get('dependencies')}")
npm_lock = json.loads(read("scripts/toolchain/npm/package-lock.json"))
if npm_lock.get("lockfileVersion") != 3:
    fail("npm package-lock.json must be lockfileVersion 3")
packages = npm_lock.get("packages") or {}
if (packages.get("") or {}).get("dependencies") != expected_npm:
    fail("npm lock root dependencies mismatch")
for target in expected_npm:
    key = "node_modules/" + target
    if (packages.get(key) or {}).get("version") != expected_npm[target]:
        fail(f"npm lock missing exact direct pin: {target}@{expected_npm[target]}")
npm_entries = 0
for key, val in packages.items():
    if not key:
        continue
    npm_entries += 1
    ver = val.get("version")
    integrity = val.get("integrity", "")
    resolved = val.get("resolved", "")
    if not key.startswith("node_modules/"):
        fail(f"unexpected npm lock package key: {key}")
    if not re.fullmatch(r"sha512-[A-Za-z0-9+/]+={0,2}", integrity):
        fail(f"npm lock entry lacks sha512 integrity: {key}")
    if not resolved.startswith("https://registry.npmjs.org/"):
        fail(f"npm lock entry non-registry resolved URL: {key} -> {resolved}")
    if not ver:
        fail(f"npm lock entry without version: {key}")
    try:
        raw = base64.b64decode(integrity.split("-", 1)[1], validate=True)
    except Exception as exc:
        fail(f"invalid npm integrity for {key}: {exc}")
    if len(raw) != 64:
        fail(f"npm sha512 integrity wrong length for {key}")
if npm_entries < 6:
    fail(f"npm lock unexpectedly small ({npm_entries} packages)")

# ---------------------------------------------------------------------------
# 3. Ruby lockfile: exact evil-winrm 4.1 + transitive versions, no git/path.
# ---------------------------------------------------------------------------
gemfile = read("scripts/toolchain/ruby/Gemfile")
if not re.search(r'^\s*gem\s+"evil-winrm",\s*"4\.1"\s*$', gemfile, re.M):
    fail("Gemfile must pin evil-winrm to exact 4.1")
gemlock = read("scripts/toolchain/ruby/Gemfile.lock")
if re.search(r"(?m)^(GIT|PATH)\s*$", gemlock):
    fail("Gemfile.lock must not use git/path sources")
if not re.search(r"^    evil-winrm \(4\.1\)$", gemlock, re.M):
    fail("Gemfile.lock missing evil-winrm (4.1) spec")
if not re.search(r"^  evil-winrm \(= 4\.1\)$", gemlock, re.M):
    fail("Gemfile.lock missing evil-winrm (= 4.1) dependency")
gem_specs = re.findall(r"(?m)^    ([A-Za-z0-9_.-]+) \(([^)]+)\)$", gemlock)
if len(gem_specs) < 20:
    fail(f"Gemfile.lock unexpectedly small ({len(gem_specs)} specs)")
if len({n for n, _ in gem_specs}) != len(gem_specs):
    fail("Gemfile.lock has duplicate gem specs")
for name, ver in gem_specs:
    if not re.fullmatch(r"[0-9][0-9A-Za-z.\-]*", ver):
        fail(f"invalid Gemfile.lock version for {name}: {ver}")
for plat in ("ruby", "x86_64-linux", "aarch64-linux"):
    if not re.search(rf"^  {re.escape(plat)}$", gemlock, re.M):
        fail(f"Gemfile.lock missing platform {plat}")

# ---------------------------------------------------------------------------
# 4. Dockerfile / installer wiring for locks and SBOM.
# ---------------------------------------------------------------------------
dockerfile = read("Dockerfile")
py_installer = read("scripts/toolchain/install-python-tools.sh")
for needle in (
    "npm ci --ignore-scripts --no-fund --no-audit",
    "scripts/toolchain/npm/package.json",
    "scripts/toolchain/npm/package-lock.json",
    "/usr/local/bin/playwright-mcp",
    "/usr/local/bin/playwright-cli",
    "playwright install --with-deps chromium",
    "scripts/toolchain/ruby/Gemfile.lock",
    "bundle install",
    "--frozen",
    "GEM_HOME=/out/gems",
    "/out/gems/bin/evil-winrm",
    "scripts/toolchain/install-python-tools.sh",
    "scripts/toolchain/requirements-python.lock.txt",
    "generate-sbom.sh",
    "/usr/share/artex/sbom.json",
    "/opt/artex-tools/bin",
    "/ms-playwright",
    "PLAYWRIGHT_BROWSERS_PATH=/ms-playwright",
):
    require(needle, dockerfile, "Dockerfile")
if re.search(r"npm\s+install\s+-g", dockerfile):
    fail("Dockerfile still uses unpinned npm install -g")
if re.search(r"gem\s+install\b", dockerfile):
    fail("Dockerfile still uses unpacked gem install")
for needle in (
    "--require-hashes",
    "--no-deps",
    "--no-cache-dir",
    "--disable-pip-version-check",
    "requirements-python.lock.txt",
    "pip check",
):
    require(needle, py_installer, "install-python-tools.sh")
if re.search(r'pip\s+install[^\n]*-r\s+"\$REQ"', py_installer):
    fail("install-python-tools.sh still installs requirements-python.txt directly")

wrapper = read("scripts/toolchain/wrappers/evil-winrm")
for needle in (
    "GEM_HOME=/opt/artex-tools/bin/gems",
    "GEM_PATH=/opt/artex-tools/bin/gems",
    "/opt/artex-tools/bin/gems/bin/evil-winrm",
):
    require(needle, wrapper, "wrappers/evil-winrm")

# ---------------------------------------------------------------------------
# 5. SBOM generator: deterministic output + schema/content checks on fixture.
# ---------------------------------------------------------------------------
sbom_script = ROOT / "scripts/toolchain/generate-sbom.sh"
tmp = Path(tempfile.mkdtemp(prefix="artex-p12-sbom-"))
try:
    rf = tmp / "rootfs"
    (rf / "etc").mkdir(parents=True)
    (rf / "var/lib/dpkg").mkdir(parents=True)
    (rf / "opt/artex-tools/bin/jadx-dist/lib").mkdir(parents=True)
    (rf / "opt/sqlmap").mkdir(parents=True)
    (rf / "opt/nuclei-templates").mkdir(parents=True)
    (rf / "usr/share/artex/wordlists").mkdir(parents=True)
    (rf / "usr/local/bin").mkdir(parents=True)
    (rf / "ms-playwright/chromium-1260/chrome-linux64").mkdir(parents=True)

    (rf / "etc/os-release").write_text(
        'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n'
    )

    apt_pins = []
    for raw in read("scripts/toolchain/apt-packages.txt").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            fail(f"unpinned apt line: {line}")
        apt_pins.append(tuple(line.split("=", 1)))
    status_lines = []
    for pkg, ver in apt_pins:
        status_lines += [
            f"Package: {pkg}",
            "Status: install ok installed",
            "Priority: optional",
            "Section: misc",
            "Installed-Size: 1",
            "Maintainer: fixture <fixture@example.invalid>",
            "Architecture: amd64",
            f"Version: {ver}",
            "Description: SBOM fixture package",
            "",
        ]
    status_lines += [
        "Package: fixture-transitive",
        "Status: install ok installed",
        "Priority: optional",
        "Section: misc",
        "Installed-Size: 1",
        "Maintainer: fixture <fixture@example.invalid>",
        "Architecture: amd64",
        "Version: 9.9.9-1",
        "Description: SBOM fixture transitive package",
        "",
    ]
    (rf / "var/lib/dpkg/status").write_text("\n".join(status_lines) + "\n")

    # Fixture venv dist-info for every lock package + one source-installed extra.
    site = rf / "opt/artex-tools/bin/venv/lib/python3.12/site-packages"
    for name, ver, _ in lock_entries:
        dist = site / f"{name.replace('-', '_')}-{ver}.dist-info"
        dist.mkdir(parents=True, exist_ok=True)
        (dist / "METADATA").write_text(f"Name: {name}\nVersion: {ver}\n")
    extra = site / "enum4linux_ng-1.3.10.dist-info"
    extra.mkdir(parents=True)
    (extra / "METADATA").write_text("Name: enum4linux-ng\nVersion: 1.3.10\n")

    fake_nuclei = b"#!/bin/sh\necho fake-nuclei\n"
    nuclei_path = rf / "opt/artex-tools/bin/nuclei"
    nuclei_path.write_bytes(fake_nuclei)
    nuclei_path.chmod(0o755)
    (rf / "opt/artex-tools/bin/evil-winrm").write_text("#!/bin/sh\necho fake\n")
    (rf / "opt/artex-tools/bin/jadx").write_text("#!/bin/sh\necho fake\n")
    (rf / "opt/artex-tools/bin/jadx-dist/lib/jadx-1.5.7-all.jar").write_bytes(b"fake-jar")
    (rf / "opt/sqlmap/sqlmap.py").write_bytes(b"print('fake sqlmap')\n")
    (rf / "usr/local/bin/artex-bounty-tool").write_bytes(b"#!/usr/bin/env python3\n")
    pivot_fixture = b"#!/usr/bin/env python3\n# fake pivot\n"
    pivot_path = rf / "usr/local/bin/artex-pivot"
    pivot_path.write_bytes(pivot_fixture)
    pivot_path.chmod(0o755)
    (rf / "usr/share/artex/wordlists/common.txt").write_text("admin\n")
    (rf / "opt/nuclei-templates/fixture.yaml").write_text("id: fixture\n")
    fake_chrome = b"fake-chrome"
    chrome = rf / "ms-playwright/chromium-1260/chrome-linux64/chrome"
    chrome.write_bytes(fake_chrome)

    def run_sbom(out: Path):
        env = os.environ.copy()
        env.update(
            {
                "ROOTFS": str(rf),
                "TOOLCHAIN_DIR": str(TC),
                "DOCKERFILE": str(ROOT / "Dockerfile"),
                "ARTEX_VERSION": "test",
                "SBOM_STRICT": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
        )
        proc = subprocess.run(
            ["bash", str(sbom_script), str(out)],
            env=env,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            fail(f"generate-sbom.sh failed: {proc.stderr.strip()} {proc.stdout.strip()}")
        if not out.is_file():
            fail("generate-sbom.sh did not create output file")
        return out.read_bytes()

    out1 = tmp / "sbom1.json"
    out2 = tmp / "sbom2.json"
    b1 = run_sbom(out1)
    b2 = run_sbom(out2)
    if b1 != b2:
        fail("SBOM generation is not deterministic")
    try:
        sbom = json.loads(b1)
    except Exception as exc:
        fail(f"SBOM is not valid JSON: {exc}")
    if sbom.get("bomFormat") != "CycloneDX" or sbom.get("specVersion") != "1.5":
        fail("SBOM is not CycloneDX 1.5")
    if not re.fullmatch(r"urn:uuid:[0-9a-f-]{36}", sbom.get("serialNumber", "")):
        fail("SBOM serialNumber missing/invalid")
    if sbom.get("version") != 1:
        fail("SBOM version must be 1")
    comps = sbom.get("components")
    if not isinstance(comps, list) or len(comps) < 100:
        fail(f"SBOM components missing/too small ({len(comps) if isinstance(comps, list) else 'n/a'})")
    for c in comps:
        if not c.get("type") or not c.get("name") or not c.get("version"):
            fail(f"SBOM component missing type/name/version: {c}")
        for h in c.get("hashes", []):
            alg = h.get("alg")
            content = str(h.get("content", ""))
            if alg == "SHA-256" and not re.fullmatch(r"[0-9a-f]{64}", content):
                fail(f"invalid SHA-256 in SBOM for {c['name']}")
            if alg == "SHA-512" and not re.fullmatch(r"[0-9a-f]{128}", content):
                fail(f"invalid SHA-512 in SBOM for {c['name']}")

    def find(ctype, name, version=None, purl=None):
        for c in comps:
            if c.get("type") == ctype and c.get("name") == name:
                if version is not None and c.get("version") != version:
                    continue
                if purl is not None and c.get("purl") != purl:
                    continue
                return c
        return None

    for image in ("debian:bookworm-slim", "python:3.12-slim-bookworm", "golang:1.26-bookworm"):
        c = find("container", image)
        if not c or not c["version"].startswith("sha256:"):
            fail(f"SBOM missing digest-pinned base image component: {image}")
    for pkg, ver in (apt_pins[0], ("ripgrep", dict(apt_pins).get("ripgrep"))):
        c = find("library", pkg, ver)
        if not c or not any(
            p.get("name") == "artex:pinned-version" and p.get("value") == ver
            for p in c.get("properties", [])
        ):
            fail(f"SBOM missing pinned apt component: {pkg}={ver}")
    c = find("library", "fixture-transitive", "9.9.9-1")
    if not c:
        fail("SBOM missing dpkg-queried transitive apt package")
    for name, ver, hashes in (lock_entries[0], lock_entries[-1]):
        c = find("library", name, ver)
        if not c or len(c.get("hashes", [])) != len(hashes):
            fail(f"SBOM Python lock component/hash mismatch: {name}=={ver}")
    if not find("library", "enum4linux-ng", "1.3.10"):
        fail("SBOM missing venv extra package")
    c = find("library", "playwright", "1.66.1")
    if not c or not any(h.get("alg") == "SHA-512" for h in c.get("hashes", [])):
        fail("SBOM missing npm playwright component with SHA-512 integrity")
    if not find("library", "@playwright/mcp", "0.0.88"):
        fail("SBOM missing npm @playwright/mcp component")
    if not find("library", "evil-winrm", "4.1"):
        fail("SBOM missing gem evil-winrm component")
    c = find("application", "artex-pivot", "test")
    expected_pivot_sha = hashlib.sha256(pivot_fixture).hexdigest()
    if not c or not any(h.get("content") == expected_pivot_sha for h in c.get("hashes", [])):
        fail("SBOM missing artex-pivot helper hash")
    c = find("application", "nuclei", "3.11.1")
    expected_nuclei_sha = hashlib.sha256(fake_nuclei).hexdigest()
    if not c or not any(h.get("content") == expected_nuclei_sha for h in c.get("hashes", [])):
        fail("SBOM missing nuclei binary version/hash")
    c = find("data", "nuclei-templates", "10.5.4")
    if not c or not any(
        h.get("content") == "403b5f3f23386ff59f044f374206125f75d8f777af844c53af12e498a8dc88e2"
        for h in c.get("hashes", [])
    ):
        fail("SBOM missing nuclei-templates pin/hash")
    if not find("data", "seclists-wordlists", "145f1f45ba7bc5fd6b3966d3a79bf95654deb20e"):
        fail("SBOM missing wordlists commit component")
    c = find("application", "chromium-1260", "1260")
    expected_chrome_sha = hashlib.sha256(fake_chrome).hexdigest()
    if not c or not any(h.get("content") == expected_chrome_sha for h in c.get("hashes", [])):
        fail("SBOM missing Playwright Chromium revision/hash")
finally:
    shutil.rmtree(tmp, ignore_errors=True)

# ---------------------------------------------------------------------------
# 6. check-toolchain standard greps for apt pins and 19 wrapper tests are
#    still enforced by scripts/check-toolchain.sh; this verifier focuses on
#    the P12 lock/SBOM invariants.
# ---------------------------------------------------------------------------
print(
    f"verify_supply_chain: OK (python lock {len(lock_entries)} pkg/{total_hashes} hashes, "
    f"npm {npm_entries} pkg, gems {len(gem_specs)} specs, SBOM deterministic {len(comps)} components)"
)
