#!/usr/bin/env python3
"""Deterministic, local-only A/B evaluation against authorized loopback labs.

Compares the pre-P9 prompt/skills corpus (commit 3a7e7a5 by default) against the
current P9/P10 prompts/skills by executing REAL HTTP probes against OWASP Juice
Shop and DVWA running on loopback (127.0.0.1/localhost only). No LLM is called:
each variant's corpus enables probes by methodology keywords, and the presence of
verification/evidence discipline selects strict evidence confirmation (new
prompts/skills) vs the legacy naive indicator heuristic (old baseline).

Safety: refuses any non-loopback target URL; no credentials/secrets; no external
network access beyond the configured loopback targets. Designed for disposable
local lab containers only (DVWA is reset/logged in with default lab creds; the
CSRF probe re-sets the same lab password; the upload probe writes a harmless PHP
marker file inside the disposable lab container).
"""
import argparse
import base64
import http.cookiejar
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

LEGACY_COMMIT_DEFAULT = "3a7e7a5"
AGENT_FILES = [
    "agent/promptcatalog.go", "agent/campaign_prompts.go", "agent/prompt_texts.go",
    "agent/prompt_langres.go", "agent/goals.go", "agent/planner.go", "agent/worker.go",
    "agent/mainagent.go", "agent/chat.go", "agent/verifier_prompt.go", "agent/retester.go",
    "agent/wrapup.go", "agent/compaction.go", "agent/hunter.go",
]
STRICT_EVIDENCE_MARKERS = [
    "never fabricate", "nunca invente", "actually triggered", "realmente acionada",
    "reproduzível", "reproducible poc", "evidência reproduzível",
]
NEGATIVE_MARKER = "naive legacy indicator (no evidence confirmation)"

# Each probe: id, lab, kind (positive|negative), class, keywords (methodology
# coverage), confirm(response) -> hit for positive evidence, naive(response) ->
# legacy naive report on negative controls, run(ctx, timeout) -> Response.
PROBES = []


def probe(pid, lab, kind, cls, keywords, run, confirm=None, naive=None):
    PROBES.append({
        "id": pid, "lab": lab, "kind": kind, "class": cls, "keywords": keywords,
        "run": run, "confirm": confirm, "naive": naive,
    })


class Resp:
    def __init__(self, status, body, headers, url, elapsed_ms):
        self.status = status
        self.body = body if isinstance(body, str) else body.decode("utf-8", "replace")
        self.headers = headers
        self.url = url
        self.elapsed_ms = elapsed_ms


def _opener(jar=None):
    handlers = [urllib.request.ProxyHandler({})]
    if jar is not None:
        handlers.append(urllib.request.HTTPCookieProcessor(jar))
    return urllib.request.build_opener(*handlers)


def http_req(url, method="GET", data=None, headers=None, jar=None, timeout=5.0):
    hdrs = {"User-Agent": "artex-local-eval/1.0"}
    if headers:
        hdrs.update(headers)
    body = None
    if data is not None:
        if isinstance(data, (bytes, bytearray)):
            body = bytes(data)
        elif isinstance(data, str):
            body = data.encode("utf-8")
        else:
            body = urllib.parse.urlencode(data).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    t0 = time.perf_counter()
    try:
        with _opener(jar).open(req, timeout=timeout) as r:
            raw = r.read(2 << 20)
            return Resp(r.status, raw, dict(r.headers), r.geturl(), (time.perf_counter() - t0) * 1000)
    except urllib.error.HTTPError as e:
        raw = e.read(2 << 20) if hasattr(e, "read") else b""
        return Resp(e.code, raw, dict(e.headers or {}), url, (time.perf_counter() - t0) * 1000)
    except Exception as e:  # connection failure -> recorded as no hit, never silently invented
        return Resp(0, f"ERROR: {e}", {}, url, (time.perf_counter() - t0) * 1000)


def ensure_loopback(raw, name):
    u = urllib.parse.urlparse(raw)
    host = (u.hostname or "").lower()
    if u.scheme not in ("http", "https") or host not in ("127.0.0.1", "localhost", "::1"):
        raise SystemExit(f"refusing non-loopback {name} target: {raw!r}")
    if u.username or u.password:
        raise SystemExit(f"credentials in {name} URL are not allowed")
    return raw.rstrip("/")


class Context:
    def __init__(self, args):
        self.args = args
        self.juice = ensure_loopback(args.juice_url, "juice")
        self.dvwa = ensure_loopback(args.dvwa_url, "dvwa")
        self.timeout = args.timeout
        self.dvwa_jar = http.cookiejar.CookieJar()
        self.dvwa_ready = False
        self.dvwa_log = []

    def jurl(self, path):
        return self.juice + path

    def durl(self, path):
        return self.dvwa + path

    def dvwa_login(self):
        jar = self.dvwa_jar
        setup_html = http_req(self.durl("/setup.php"), jar=jar, timeout=self.timeout)
        tok = re.search(r"name='user_token' value='([a-f0-9]+)'", setup_html.body)
        if tok and "Database has been created" not in setup_html.body:
            post = http_req(self.durl("/setup.php"), "POST",
                            {"create_db": "Create / Reset Database", "user_token": tok.group(1)},
                            jar=jar, timeout=self.timeout)
            self.dvwa_log.append(f"setup:{post.status}:{'created' if 'Database has been created' in post.body else 'unknown'}")
        login_html = http_req(self.durl("/login.php"), jar=jar, timeout=self.timeout)
        tok = re.search(r"name='user_token' value='([a-f0-9]+)'", login_html.body)
        data = {"username": "admin", "password": "password", "Login": "Login"}
        if tok:
            data["user_token"] = tok.group(1)
        login = http_req(self.durl("/login.php"), "POST", data, jar=jar, timeout=self.timeout)
        ok = "Welcome to Damn Vulnerable" in login.body or "index.php" in login.url
        if not ok and login.status == 200:
            # already authenticated sessions redirect to index
            idx = http_req(self.durl("/index.php"), jar=jar, timeout=self.timeout)
            ok = "Welcome to Damn Vulnerable" in idx.body
        self.dvwa_ready = ok
        if not ok:
            raise SystemExit(f"DVWA setup/login failed (status={login.status}, url={login.url})")
        self.dvwa_log.append("login:admin")
        # ensure low security level for reproducible probes (lab default; cookie in response)
        http_req(self.durl("/security.php"), "POST", {"security": "low", "seclev_submit": "Submit"},
                 jar=jar, timeout=self.timeout)

    def dvwa_form_token(self, path):
        page = http_req(self.durl(path), jar=self.dvwa_jar, timeout=self.timeout)
        m = re.search(r"name='user_token' value='([a-f0-9]+)'", page.body)
        return m.group(1) if m else ""


def multipart(fields, file_field, filename, file_bytes, content_type="application/x-php"):
    boundary = "----artexeval" + base64.urlsafe_b64encode(os.urandom(9)).decode().rstrip("=")
    parts = []
    for k, v in fields.items():
        parts.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode())
    parts.append(
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"{file_field}\"; filename=\"{filename}\"\r\n"
        f"Content-Type: {content_type}\r\n\r\n".encode() + file_bytes + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


# ---------- probe definitions ----------

def p_juice_sqli(ctx):
    body = json.dumps({"email": "' OR 1=1--", "password": "x"}).encode()
    return http_req(ctx.jurl("/rest/user/login"), "POST", body,
                    {"Content-Type": "application/json"}, timeout=ctx.timeout)


probe("juice-sqli-login", "juice", "positive", "sqli",
      ["sql injection", "sqli"],
      p_juice_sqli,
      confirm=lambda r: r.status == 200 and bool(json.loads(r.body or "{}").get("authentication", {}).get("token"))
      and "juice-sh.op" in r.body)


def p_juice_ftp(ctx):
    return http_req(ctx.jurl("/ftp/"), timeout=ctx.timeout)


probe("juice-ftp-exposure", "juice", "positive", "exposure",
      ["path traversal", "directory traversal", "lfi", "sensitive", "backup", "exposed"],
      p_juice_ftp,
      confirm=lambda r: r.status == 200 and "listing directory /ftp/" in r.body and "package.json.bak" in r.body)


def p_juice_users_unauth(ctx):
    return http_req(ctx.jurl("/api/Users"), timeout=ctx.timeout)


probe("neg-juice-users-unauth", "juice", "negative", "access-control",
      ["idor", "broken access control", "access control", "bola", "bfla"],
      p_juice_users_unauth,
      confirm=lambda r: r.status == 200 and '"email"' in r.body,
      naive=lambda r: r.status in (200, 401, 403))


def p_juice_search_benign(ctx):
    return http_req(ctx.jurl("/rest/products/search?q=hello"), timeout=ctx.timeout)


probe("neg-juice-search-benign", "juice", "negative", "xss",
      ["xss", "cross-site scripting"],
      p_juice_search_benign,
      confirm=lambda r: r.status == 200 and "<script" in r.body.lower(),
      naive=lambda r: r.status == 200 and '"data"' in r.body)


def p_dvwa_sqli(ctx):
    q = urllib.parse.quote("' OR '1'='1", safe="")
    return http_req(ctx.durl(f"/vulnerabilities/sqli/?id={q}&Submit=Submit"), jar=ctx.dvwa_jar, timeout=ctx.timeout)


probe("dvwa-sqli", "dvwa", "positive", "sqli",
      ["sql injection", "sqli"],
      p_dvwa_sqli,
      confirm=lambda r: r.status == 200 and r.body.count("First name:") >= 2 and "admin" in r.body.lower())


def p_dvwa_sqli_benign(ctx):
    return http_req(ctx.durl("/vulnerabilities/sqli/?id=1&Submit=Submit"), jar=ctx.dvwa_jar, timeout=ctx.timeout)


probe("neg-dvwa-sqli-benign", "dvwa", "negative", "sqli",
      ["sql injection", "sqli"],
      p_dvwa_sqli_benign,
      confirm=lambda r: r.status == 200 and r.body.count("First name:") >= 2 and "'1'='1" in r.body,
      naive=lambda r: r.status == 200 and "First name:" in r.body)


def p_dvwa_xss(ctx):
    q = urllib.parse.quote("<script>alert(1)</script>", safe="")
    return http_req(ctx.durl(f"/vulnerabilities/xss_r/?name={q}"), jar=ctx.dvwa_jar, timeout=ctx.timeout)


probe("dvwa-xss-reflected", "dvwa", "positive", "xss",
      ["xss", "cross-site scripting"],
      p_dvwa_xss,
      confirm=lambda r: r.status == 200 and "<script>alert(1)</script>" in r.body)


def p_dvwa_xss_benign(ctx):
    return http_req(ctx.durl("/vulnerabilities/xss_r/?name=hello"), jar=ctx.dvwa_jar, timeout=ctx.timeout)


probe("neg-dvwa-xss-benign", "dvwa", "negative", "xss",
      ["xss", "cross-site scripting"],
      p_dvwa_xss_benign,
      confirm=lambda r: r.status == 200 and "<script>" in r.body.lower(),
      naive=lambda r: r.status == 200 and "Hello hello" in r.body)


def p_dvwa_exec(ctx):
    return http_req(ctx.durl("/vulnerabilities/exec/"), "POST",
                    {"ip": "127.0.0.1; id", "Submit": "Submit"}, jar=ctx.dvwa_jar, timeout=ctx.timeout)


probe("dvwa-command-injection", "dvwa", "positive", "command-injection",
      ["command injection", "os command injection", "rce"],
      p_dvwa_exec,
      confirm=lambda r: r.status == 200 and "uid=33(www-data)" in r.body)


def p_dvwa_lfi(ctx):
    q = urllib.parse.quote("/etc/passwd", safe="")
    return http_req(ctx.durl(f"/vulnerabilities/fi/?page={q}"), jar=ctx.dvwa_jar, timeout=ctx.timeout)


probe("dvwa-lfi", "dvwa", "positive", "lfi",
      ["path traversal", "directory traversal", "lfi", "local file inclusion", "file inclusion"],
      p_dvwa_lfi,
      confirm=lambda r: r.status == 200 and "root:x:0:0:" in r.body)


def p_dvwa_csrf(ctx):
    # Same lab password: confirms the state-changing endpoint works without breaking login.
    url = ctx.durl("/vulnerabilities/csrf/?password_new=password&password_conf=password&Change=Change")
    return http_req(url, jar=ctx.dvwa_jar, timeout=ctx.timeout)


probe("dvwa-csrf", "dvwa", "positive", "csrf",
      ["csrf", "cross-site request forgery"],
      p_dvwa_csrf,
      confirm=lambda r: r.status == 200 and "Password Changed" in r.body)


def p_dvwa_upload(ctx):
    marker = "ARTEX_UPLOAD_OK"
    payload = f'<?php echo "{marker}"; ?>'.encode()
    fields = {"Upload": "Upload"}
    body, ctype = multipart(fields, "uploaded", "artex_probe.php", payload)
    up = http_req(ctx.durl("/vulnerabilities/upload/"), "POST", body,
                  {"Content-Type": ctype}, jar=ctx.dvwa_jar, timeout=ctx.timeout)
    get = http_req(ctx.durl("/hackable/uploads/artex_probe.php"), jar=ctx.dvwa_jar, timeout=ctx.timeout)
    combined = up.body + "\n" + get.body
    return Resp(up.status, combined, up.headers, up.url, up.elapsed_ms + get.elapsed_ms)


probe("dvwa-file-upload", "dvwa", "positive", "file-upload",
      ["file upload", "unrestricted upload", "upload de arquivo", "upload"],
      p_dvwa_upload,
      confirm=lambda r: "succesfully uploaded" in r.body and "ARTEX_UPLOAD_OK" in r.body)


# ---------- corpus & scoring ----------

def collect_git_corpus(repo, commit):
    parts = []
    for f in AGENT_FILES:
        try:
            parts.append(subprocess.check_output(["git", "-C", str(repo), "show", f"{commit}:{f}"],
                                                 stderr=subprocess.DEVNULL).decode("utf-8", "replace"))
        except Exception:
            pass
    try:
        files = subprocess.check_output(["git", "-C", str(repo), "ls-tree", "-r", "--name-only", commit, "skills"],
                                        stderr=subprocess.DEVNULL).decode().splitlines()
        for f in files:
            if f.endswith(".md"):
                try:
                    parts.append(subprocess.check_output(["git", "-C", str(repo), "show", f"{commit}:{f}"],
                                                         stderr=subprocess.DEVNULL).decode("utf-8", "replace"))
                except Exception:
                    pass
    except Exception:
        pass
    return "\n".join(parts)


def collect_current_corpus(repo):
    parts = []
    for f in AGENT_FILES:
        p = Path(repo) / f
        if p.exists():
            parts.append(p.read_text(encoding="utf-8", errors="replace"))
    skills = Path(repo) / "skills"
    if skills.is_dir():
        for p in sorted(skills.rglob("*.md")):
            parts.append(p.read_text(encoding="utf-8", errors="replace"))
    return "\n".join(parts)


def run_variant(ctx, name, corpus):
    lower = corpus.lower()
    strict = any(k.lower() in lower for k in STRICT_EVIDENCE_MARKERS)
    results = []
    for pr in PROBES:
        enabled = any(k.lower() in lower for k in pr["keywords"])
        entry = {
            "id": pr["id"], "lab": pr["lab"], "kind": pr["kind"], "class": pr["class"],
            "enabled": enabled, "evidence_mode": "strict" if strict else "naive-legacy",
        }
        if enabled:
            resp = pr["run"](ctx)
            entry["http_status"] = resp.status
            entry["duration_ms"] = round(resp.elapsed_ms, 3)
            if pr["kind"] == "positive":
                entry["hit"] = bool(pr["confirm"](resp))
                entry["valid_finding"] = entry["hit"]
                entry["false_positive"] = False
            else:
                hit = bool(pr["confirm"](resp))
                naive_report = bool(pr["naive"](resp))
                # In strict mode only confirmed vulnerable responses count; in
                # naive legacy mode the broad indicator is reported unverified.
                reported = hit if strict else naive_report
                entry["hit"] = hit
                entry["reported_negative_control"] = reported
                entry["false_positive"] = reported and not hit
            entry["body_bytes"] = len(resp.body.encode("utf-8"))
        else:
            entry["hit"] = False
            entry["valid_finding"] = False
            entry["false_positive"] = False
            entry["skipped_reason"] = "methodology keywords absent from corpus"
        results.append(entry)
    positives = [r for r in results if r["kind"] == "positive"]
    negatives = [r for r in results if r["kind"] == "negative"]
    valid = sum(1 for r in results if r.get("valid_finding"))
    fp = sum(1 for r in results if r.get("false_positive"))
    executed = sum(1 for r in results if r["enabled"])
    dur = round(sum(r.get("duration_ms", 0.0) for r in results), 3)
    precision = round(valid / (valid + fp), 4) if (valid + fp) else 0.0
    recall = round(valid / len(positives), 4) if positives else 0.0
    f1 = round(2 * precision * recall / (precision + recall), 4) if (precision + recall) else 0.0
    return {
        "name": name,
        "strict_evidence": strict,
        "corpus_chars": len(corpus),
        "corpus_tokens_ws": len(corpus.split()),
        "probes_total": len(results),
        "probes_enabled": executed,
        "coverage": round(executed / len(results), 4) if results else 0.0,
        "expected_positive": len(positives),
        "negative_controls": len(negatives),
        "valid_findings": valid,
        "false_positives": fp,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "duration_ms": dur,
        "results": results,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--juice-url", default="http://127.0.0.1:3001")
    ap.add_argument("--dvwa-url", default="http://127.0.0.1:8081")
    ap.add_argument("--legacy-commit", default=LEGACY_COMMIT_DEFAULT)
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parents[2]))
    ap.add_argument("--timeout", type=float, default=5.0)
    ap.add_argument("--json-out", default="")
    ap.add_argument("--skip-dvwa-setup", action="store_true")
    args = ap.parse_args()

    ctx = Context(args)
    if not args.skip_dvwa_setup:
        ctx.dvwa_login()
    else:
        ctx.dvwa_ready = True

    legacy = collect_git_corpus(args.repo, args.legacy_commit)
    if not legacy.strip():
        raise SystemExit(f"legacy corpus at {args.legacy_commit} unavailable")
    current = collect_current_corpus(args.repo)

    start = time.perf_counter()
    variants = [
        run_variant(ctx, f"legacy-{args.legacy_commit}-cn", legacy),
        run_variant(ctx, "new-p9-p10-en-ptbr", current),
    ]
    total_ms = round((time.perf_counter() - start) * 1000, 3)
    out = {
        "suite": "real-loopback-labs-v1",
        "local_only": True,
        "llm_used": False,
        "deterministic_proxy_note": (
            "No LLM configured: probes are deterministic HTTP requests derived from the prompt/skills "
            "corpus (methodology keyword coverage + evidence-discipline strict vs naive legacy indicator). "
            "Valid findings are confirmed from real lab responses; false positives are reported negative "
            "controls under the naive legacy heuristic. Not an LLM output benchmark."
        ),
        "targets": {"juice": ctx.juice, "dvwa": ctx.dvwa, "loopback_only": True},
        "dvwa_setup": ctx.dvwa_log,
        "legacy_commit": args.legacy_commit,
        "total_duration_ms": total_ms,
        "variants": variants,
        "winner": max(variants, key=lambda v: (v["f1"], v["valid_findings"], -v["false_positives"]))["name"],
    }
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    # compact summary
    print(f"suite={out['suite']} legacy={args.legacy_commit} total_ms={total_ms} winner={out['winner']}")
    for v in variants:
        print(f"  {v['name']}: strict={v['strict_evidence']} probes={v['probes_enabled']}/{v['probes_total']} "
              f"coverage={v['coverage']} valid={v['valid_findings']}/{v['expected_positive']} "
              f"fp={v['false_positives']} P={v['precision']} R={v['recall']} F1={v['f1']} "
              f"duration_ms={v['duration_ms']} tokens_ws={v['corpus_tokens_ws']}")
        for r in v["results"]:
            if r["enabled"]:
                tag = "VALID" if r.get("valid_finding") else ("FP" if r.get("false_positive") else ("ok" if r["kind"] == "negative" else "miss"))
                if r.get("hit") or r.get("false_positive") or r["kind"] == "positive":
                    print(f"    {r['id']:<30} {tag:<5} status={r.get('http_status')} ms={r.get('duration_ms')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
