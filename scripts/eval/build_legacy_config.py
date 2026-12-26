#!/usr/bin/env python3
"""Build a legacy prompt/skill config bundle from a git commit (for A/B matrix).

Outputs a config-as-code JSON compatible with POST /api/config/import (schema
version 1). It contains only prompts/report templates/skills from the checkout
(no secrets). Intended for the isolated P13 legacy arm on a disposable stack.
"""
import argparse
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", default=".")
    ap.add_argument("--commit", default="3a7e7a5")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    repo = Path(args.repo).resolve()
    out = Path(args.out).resolve()
    with tempfile.TemporaryDirectory(prefix="artex-legacy-") as td:
        root = Path(td) / "src"
        root.mkdir()
        archive = subprocess.run(["git", "-C", str(repo), "archive", args.commit],
                                 check=True, capture_output=True)
        subprocess.run(["tar", "-x", "-C", str(root)], input=archive.stdout, check=True)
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
    }
    raw, err := json.MarshalIndent(out, "", " ")
    if err != nil { panic(err) }
    if err := os.WriteFile(os.Getenv("LEGACY_PROMPTS_OUT"), raw, 0600); err != nil { panic(err) }
}
''', encoding="utf-8")
        env = dict(os.environ)
        env["LEGACY_PROMPTS_OUT"] = str(prompts_file)
        env.setdefault("GOFLAGS", "-mod=mod")
        subprocess.run(["go", "run", "./cmd/legacydump"], cwd=root, env=env, check=True)
        data = json.loads(prompts_file.read_text(encoding="utf-8"))
        prompts = []
        for key, tmpl in sorted(data.get("seeds", {}).items()):
            prompts.append({"agent_key": key, "engagement_mode": "pentest", "template": tmpl})
        for key, modes in sorted(data.get("modes", {}).items()):
            for mode, tmpl in sorted(modes.items()):
                prompts.append({"agent_key": key, "engagement_mode": mode, "template": tmpl})
        prompts.append({"agent_key": "verifier", "engagement_mode": "pentest", "template": data["verifier"]})
        prompts.append({"agent_key": "retester", "engagement_mode": "pentest", "template": data["retester"]})
        skills = []
        sroot = root / "skills"
        for skdir in sorted(p for p in sroot.iterdir() if p.is_dir()):
            files = {}
            for f in sorted(skdir.rglob("*")):
                if f.is_file() and f.stat().st_size <= 200 * 1024:
                    files[str(f.relative_to(skdir)).replace("\\", "/")] = f.read_text(encoding="utf-8")
            if files:
                skills.append({"name": skdir.name, "files": files})
    bundle = {
        "schema_version": 1,
        "prompts": prompts,
        "report_templates": {},
        "skills": skills,
    }
    out.write_text(json.dumps(bundle, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"commit": args.commit, "prompts": len(prompts), "skills": len(skills),
                      "bytes": out.stat().st_size}))


if __name__ == "__main__":
    main()
