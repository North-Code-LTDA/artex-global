#!/usr/bin/env python3
"""Build a legacy prompt/skill config bundle from a trusted git ancestor commit.

Outputs a config-as-code JSON compatible with POST /api/config/import (schema
version 1). It contains only prompts and skills (no secrets, no report
templates so existing templates are preserved). Intended for the isolated P13
legacy arm on a disposable stack.

Safety: the commit must be a trusted pre-P9 ancestor (ancestor of HEAD and of
--legacy-ref, default 3a7e7a5, where prompt seeds are string constants); the
generated Go dumper runs in a clean temp checkout with temp HOME/caches, a
minimal environment, GOPROXY=off and a timeout; symlinked or oversized skill
files are rejected.
"""
import argparse
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

HEX_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
AGENT_KEY_RE = re.compile(r"^[a-z][a-z0-9_]*$")
SKILL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
VALID_MODES = {"pentest", "bounty"}
MAX_PROMPTS = 200
MAX_PROMPT_BYTES = 1 << 20
MAX_SKILLS = 100
MAX_SKILL_FILES = 500
MAX_SKILL_FILE_BYTES = 256 << 10
MAX_SKILL_TOTAL_BYTES = 4 << 20


def sanitized_env(temp_root):
    """Minimal env for the legacy Go dumper: temp HOME/GOPATH/GOCACHE, host Go
    module cache (public modules only), no secrets and no network proxy."""
    host_modcache = os.environ.get("GOMODCACHE") or os.path.join(
        os.environ.get("GOPATH") or os.path.expanduser("~/go"), "pkg", "mod")
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/go/bin:/usr/bin:/bin"),
        "HOME": str(temp_root / "home"),
        "TMPDIR": str(temp_root / "tmp"),
        "GOPATH": str(temp_root / "gopath"),
        "GOCACHE": str(temp_root / "gocache"),
        "GOMODCACHE": host_modcache,
        "GOPROXY": "off",
        "GOSUMDB": "off",
        "GOFLAGS": "-mod=mod",
    }
    for k in ("GOROOT", "CC", "CGO_ENABLED"):
        if k in os.environ:
            env[k] = os.environ[k]
    return env


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", default=".")
    ap.add_argument("--commit", default="3a7e7a5")
    ap.add_argument("--legacy-ref", default="3a7e7a5",
                    help="max legacy revision (pre-P9 commit where prompts are string constants)")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    repo = Path(args.repo).resolve()
    out = Path(args.out).resolve()
    if not HEX_RE.fullmatch(args.commit):
        raise SystemExit("--commit must be a 7-40 hex git revision")
    full_sha = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--verify", f"{args.commit}^{{commit}}"],
        check=True, capture_output=True, text=True, timeout=30).stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{40}", full_sha):
        raise SystemExit("invalid resolved commit")
    ref = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--verify", f"{args.legacy_ref}^{{commit}}"],
        check=True, capture_output=True, text=True, timeout=30).stdout.strip()
    for label, target in (("HEAD", "HEAD"), ("legacy-ref", ref)):
        anc = subprocess.run(["git", "-C", str(repo), "merge-base", "--is-ancestor", full_sha, target],
                             capture_output=True, timeout=30)
        if anc.returncode != 0:
            raise SystemExit(f"--commit must be an ancestor of {label} (trusted pre-P9 legacy revision)")

    with tempfile.TemporaryDirectory(prefix="artex-legacy-") as td:
        tdir = Path(td)
        root = tdir / "src"
        root.mkdir()
        for sub in ("home", "tmp", "gopath", "gocache"):
            (tdir / sub).mkdir(mode=0o700)
        archive = subprocess.run(["git", "-C", str(repo), "archive", full_sha],
                                 check=True, capture_output=True, timeout=60)
        subprocess.run(["tar", "-x", "-C", str(root), "--no-same-owner", "--no-same-permissions"],
                       input=archive.stdout, check=True, timeout=60)
        dump_dir = root / "cmd" / "legacydump"
        dump_dir.mkdir(parents=True, exist_ok=True)
        prompts_file = Path(td) / "prompts.json"
        (dump_dir / "main.go").write_text(
            '''package main

import (
    "encoding/json"
    "os"

    "github.com/Autumn-27/artex/agent"
)

func main() {
    out := map[string]any{
        "seeds": agent.BuiltinPromptSeeds(),
        "modes": agent.BuiltinPromptModeSeeds(),
        "verifier": agent.VerifierDefaultPrompt,
        "retester": agent.RetesterDefaultPrompt,
        "reporter": agent.ReporterDefaultPrompt,
    }
    raw, err := json.MarshalIndent(out, "", " ")
    if err != nil { panic(err) }
    if err := os.WriteFile(os.Getenv("LEGACY_PROMPTS_OUT"), raw, 0600); err != nil { panic(err) }
}
''', encoding="utf-8")
        env = sanitized_env(tdir)
        env["LEGACY_PROMPTS_OUT"] = str(prompts_file)
        subprocess.run(["go", "run", "./cmd/legacydump"], cwd=root, env=env,
                       check=True, timeout=180)
        data = json.loads(prompts_file.read_text(encoding="utf-8"))
        prompts = []

        def add_prompt(key, mode, tmpl):
            if not AGENT_KEY_RE.fullmatch(str(key)) or mode not in VALID_MODES:
                raise SystemExit(f"invalid prompt entry key={key!r} mode={mode!r}")
            if not isinstance(tmpl, str) or not tmpl or len(tmpl.encode("utf-8")) > MAX_PROMPT_BYTES:
                raise SystemExit(f"invalid prompt template for {key}/{mode}")
            prompts.append({"agent_key": key, "engagement_mode": mode, "template": tmpl})

        for key, tmpl in sorted(data.get("seeds", {}).items()):
            add_prompt(key, "pentest", tmpl)
        for key, modes in sorted(data.get("modes", {}).items()):
            for mode, tmpl in sorted(modes.items()):
                add_prompt(key, mode, tmpl)
        for key in ("verifier", "retester", "reporter"):
            tmpl = data.get(key)
            if isinstance(tmpl, str) and tmpl:
                add_prompt(key, "pentest", tmpl)
        if len(prompts) > MAX_PROMPTS:
            raise SystemExit("too many prompts for config bundle")
        # Duplicate (key, mode) pairs are rejected by the import endpoint.
        uniq = set()
        for p in prompts:
            k = (p["agent_key"], p["engagement_mode"])
            if k in uniq:
                raise SystemExit(f"duplicate prompt {k}")
            uniq.add(k)

        skills = []
        total_skill_bytes = 0
        sroot = root / "skills"
        if sroot.is_symlink() or not sroot.is_dir():
            raise SystemExit("legacy skills directory missing or symlink")
        for skdir in sorted(sroot.iterdir()):
            if skdir.is_symlink() or not skdir.is_dir():
                continue
            name = skdir.name
            if not SKILL_NAME_RE.fullmatch(name):
                raise SystemExit(f"invalid skill name {name!r}")
            resolved_dir = skdir.resolve()
            files = {}
            for f in sorted(skdir.rglob("*")):
                if f.is_symlink():
                    raise SystemExit(f"symlink rejected in skill {name}: {f}")
                if not f.is_file():
                    continue
                resolved = f.resolve()
                try:
                    rel = resolved.relative_to(resolved_dir).as_posix()
                except ValueError:
                    raise SystemExit(f"skill path escapes skill dir: {f}")
                size = f.stat().st_size
                if size > MAX_SKILL_FILE_BYTES:
                    raise SystemExit(f"skill file too large: {rel}")
                raw = f.read_bytes()
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    raise SystemExit(f"non-UTF-8 skill file: {rel}")
                if len(files) >= MAX_SKILL_FILES:
                    raise SystemExit(f"too many files in skill {name}")
                files[rel] = text
                total_skill_bytes += len(raw)
            if not files:
                continue
            if "SKILL.md" not in files:
                raise SystemExit(f"skill {name} missing SKILL.md")
            skills.append({"name": name, "files": files})
        if len(skills) > MAX_SKILLS or total_skill_bytes > MAX_SKILL_TOTAL_BYTES:
            raise SystemExit("skills bundle exceeds config import limits")
    bundle = {
        "schema_version": 1,
        "prompts": prompts,
        "skills": skills,
    }
    out.write_text(json.dumps(bundle, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"commit": full_sha, "prompts": len(prompts), "skills": len(skills),
                      "bytes": out.stat().st_size}))


if __name__ == "__main__":
    main()
