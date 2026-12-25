#!/usr/bin/env python3
"""Offline isolated tests for artex-bounty-tool (mock API + fake CLI binaries)."""
import http.server
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

SCRIPT = str(Path(__file__).resolve().parent / "artex-bounty-tool")
PROXY = "http://127.0.0.1:9999"

# Offline tests load the wrapper as a Python module in a child process and patch
# its fixed production constants in-process; the production script itself has no
# environment/CLI override for API URL, binary dir, wordlists or templates.
HARNESS = r"""
import importlib.util, json, sys
from importlib.machinery import SourceFileLoader
script = sys.argv[1]
overrides = json.loads(sys.argv[2])
args = sys.argv[3:]
loader = SourceFileLoader("artex_bounty_tool_under_test", script)
spec = importlib.util.spec_from_loader(loader.name, loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
for key, value in overrides.items():
    setattr(mod, key, value)
sys.argv = ["artex-bounty-tool"] + args
mod.main()
"""


class MockAPI:
    def __init__(self):
        self.authorize_response = {
            "allowed": True, "action": "passive", "datasources": ["crtsh"],
        }
        self.requests = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n)
                body = json.loads(raw.decode("utf-8"))
                outer.requests.append({
                    "path": self.path,
                    "token": self.headers.get("X-ARTEX-Tool-Token"),
                    "body": body,
                })
                if self.path == "/api/toolchain/authorize":
                    resp = outer.authorize_response
                elif self.path == "/api/toolchain/ingest":
                    resp = {"ok": True, "assets_accepted": len(body.get("assets", [])),
                            "assets_out_of_scope": 0, "assets_invalid": 0,
                            "facts_recorded": len(body.get("facts", []))}
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                data = json.dumps(resp).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class WrapperTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.bindir = self.dir / "bin"
        self.bindir.mkdir()
        self.wordlist_dir = self.dir / "wordlists"
        self.wordlist_dir.mkdir()
        self.templates_dir = self.dir / "templates"
        self.templates_dir.mkdir()
        self.api = MockAPI()

    def tearDown(self):
        self.api.close()
        self.tmp.cleanup()

    def fake_tool(self, name, body):
        p = self.bindir / name
        p.write_text("#!/usr/bin/env bash\n" + body + "\n", encoding="utf-8")
        p.chmod(p.stat().st_mode | stat.S_IEXEC)
        return p

    def http_auth(self, action="http"):
        return {"allowed": True, "action": action, "proxy_url": PROXY, "proxy_required": True}

    def run_wrapper(self, args, extra_env=None, overrides=None, direct=False):
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "ARTEX_TOOL_TOKEN": "test-token",
            "ARTEX_TASK_ID": "7",
            "ARTEX_INTENT_ID": "11",
            "ARTEX_TOOL_TIMEOUT": "10",
            "HTTP_PROXY": PROXY,
            "HTTPS_PROXY": PROXY,
        }
        if extra_env:
            env.update(extra_env)
        if direct:
            return subprocess.run([sys.executable, SCRIPT] + args, env=env, capture_output=True, text=True, timeout=30)
        cfg = {
            "PROD_API_URL": f"http://127.0.0.1:{self.api.port}",
            "PROD_BIN_DIR": str(self.bindir),
            "PROD_WORDLIST_DIR": str(self.wordlist_dir),
            "PROD_NUCLEI_TEMPLATES_DIR": str(self.templates_dir),
        }
        if overrides:
            cfg.update(overrides)
        cmd = [sys.executable, "-c", HARNESS, SCRIPT, json.dumps(cfg)] + args
        return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=30)

    def test_subfinder_passive_ingests_assets_and_strips_proxy_and_token(self):
        self.fake_tool("subfinder", """
if [ -n "${HTTP_PROXY:-}" ] || [ -n "${HTTPS_PROXY:-}" ]; then echo "proxy-leaked" >&2; exit 9; fi
if [ -n "${ARTEX_TOOL_TOKEN:-}" ]; then echo "token-leaked" >&2; exit 9; fi
echo '{"host":"a.example.com","source":"crtsh"}'
echo '{"host":"b.example.com","source":"crtsh"}'
""")
        proc = self.run_wrapper(["subfinder", "--target", "example.com"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        out = json.loads(proc.stdout)
        self.assertTrue(out["ok"])
        self.assertEqual(out["assets"], 2)
        self.assertEqual([r["path"] for r in self.api.requests], ["/api/toolchain/authorize", "/api/toolchain/ingest"])
        auth = self.api.requests[0]
        self.assertEqual(auth["token"], "test-token")
        self.assertEqual(auth["body"], {"task_id": 7, "intent_id": 11, "tool": "subfinder", "target": "example.com"})
        ingest = self.api.requests[1]["body"]
        self.assertEqual(ingest["intent_id"], 11)
        self.assertEqual({a["domain"] for a in ingest["assets"]}, {"a.example.com", "b.example.com"})
        self.assertEqual(len(ingest["facts"]), 1)

    def test_http_tool_requires_server_proxy_url(self):
        self.api.authorize_response = {"allowed": True, "action": "http"}
        self.fake_tool("httpx", "echo SHOULD_NOT_RUN >&2; exit 9")
        proc = self.run_wrapper(["httpx", "--target", "https://example.com"])
        self.assertEqual(proc.returncode, 3)
        out = json.loads(proc.stdout)
        self.assertFalse(out["ok"])
        self.assertIn("proxy", out["error"].lower())
        self.assertEqual(len(self.api.requests), 1)

    def test_http_tool_rejects_env_proxy_mismatch(self):
        self.api.authorize_response = self.http_auth("http")
        self.fake_tool("httpx", "echo SHOULD_NOT_RUN >&2; exit 9")
        proc = self.run_wrapper(["httpx", "--target", "https://example.com"], {"HTTP_PROXY": "http://127.0.0.1:7777", "HTTPS_PROXY": "http://127.0.0.1:7777"})
        self.assertEqual(proc.returncode, 3)
        self.assertIn("mismatch", json.loads(proc.stdout)["error"].lower())
        self.assertEqual(len(self.api.requests), 1)

    def test_httpx_passes_canonical_proxy_and_ingests_services(self):
        self.api.authorize_response = self.http_auth("http")
        self.fake_tool("httpx", f"""
if [ -n "${{ARTEX_TOOL_TOKEN:-}}" ]; then echo "token-leaked" >&2; exit 9; fi
prev=""
for a in "$@"; do
  if [ "$prev" = "-proxy" ] && [ "$a" != "{PROXY}" ]; then echo "wrong proxy $a" >&2; exit 9; fi
  prev="$a"
done
echo '{{"url":"https://example.com/login","status_code":200,"title":"Login","tech":["nginx"]}}'
""")
        proc = self.run_wrapper(["httpx", "--target", "https://example.com"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        ingest = self.api.requests[1]["body"]
        self.assertEqual(ingest["assets"][0]["url"], "https://example.com/login")
        self.assertEqual(ingest["assets"][0]["status_code"], 200)

    def test_denied_authorization_never_runs_tool(self):
        self.api.authorize_response = {"allowed": False, "reason": "outside scope"}
        self.fake_tool("subfinder", "touch " + str(self.dir / "ran"))
        proc = self.run_wrapper(["subfinder", "--target", "example.com"])
        self.assertEqual(proc.returncode, 3)
        self.assertIn("outside scope", json.loads(proc.stdout)["error"])
        self.assertFalse((self.dir / "ran").exists())
        self.assertEqual(len(self.api.requests), 1)

    def test_dnsx_uses_stdin_and_rate_limit(self):
        self.api.authorize_response = {"allowed": True, "action": "dns", "rate_limit": 3}
        self.fake_tool("dnsx", """
read -r host
echo '{"host":"'${host}'","a":["203.0.113.10"]}'
""")
        proc = self.run_wrapper(["dnsx", "--target", "example.com", "--record", "a"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        ingest = self.api.requests[1]["body"]
        self.assertEqual(ingest["assets"][0]["record_type"], "A")
        self.assertEqual(ingest["assets"][0]["record_value"], ["203.0.113.10"])

    def test_ffuf_wordlist_path_traversal_rejected(self):
        self.api.authorize_response = self.http_auth("active")
        self.fake_tool("ffuf", "exit 0")
        proc = self.run_wrapper(["ffuf", "--target", "https://example.com", "--wordlist", "../etc/passwd"])
        self.assertEqual(proc.returncode, 2)
        self.assertFalse(json.loads(proc.stdout)["ok"])
        self.assertEqual(len(self.api.requests), 1)

    def test_ffuf_appends_fuzz_and_ingests_results(self):
        self.api.authorize_response = self.http_auth("active")
        (self.wordlist_dir / "common.txt").write_text("admin\n", encoding="utf-8")
        self.fake_tool("ffuf", """
u=""; o=""; wl=""
while [ $# -gt 0 ]; do
  case "$1" in
    -u) u="$2"; shift 2;;
    -o) o="$2"; shift 2;;
    -w) wl="$2"; shift 2;;
    *) shift;;
  esac
done
case "$u" in *FUZZ*) ;; *) echo "missing FUZZ in $u" >&2; exit 9;; esac
case "$wl" in *"/wordlists/common.txt") ;; *) echo "bad wordlist $wl" >&2; exit 9;; esac
printf '{"results":[{"url":"https://example.com/admin","status":200}]}' > "$o"
""")
        proc = self.run_wrapper(["ffuf", "--target", "https://example.com", "--wordlist", "common.txt"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.api.requests[0]["body"]["target"], "https://example.com/FUZZ")
        ingest = self.api.requests[1]["body"]
        self.assertEqual(ingest["assets"][0]["url"], "https://example.com/admin")
        self.assertEqual(ingest["assets"][0]["status_code"], 200)

    def test_nuclei_emits_leads_as_facts_only(self):
        self.api.authorize_response = self.http_auth("active")
        self.fake_tool("nuclei", """
echo '{"template-id":"tech-detect","info":{"severity":"info"},"matched-at":"https://example.com/"}'
""")
        proc = self.run_wrapper(["nuclei", "--target", "https://example.com"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        ingest = self.api.requests[1]["body"]
        self.assertEqual(ingest["assets"], [])
        self.assertEqual(len(ingest["facts"]), 1)
        self.assertIn("NOT confirmed", ingest["facts"][0]["summary"])

    def test_katana_gau_wayback_and_sqlmap_parse_paths(self):
        self.api.authorize_response = self.http_auth("http")
        self.fake_tool("katana", "echo '{\"endpoint\":\"https://example.com/api\",\"method\":\"POST\"}'")
        proc = self.run_wrapper(["katana", "--target", "https://example.com"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.api.requests[1]["body"]["assets"][0]["method"], "POST")

        self.api.requests.clear()
        self.api.authorize_response = {"allowed": True, "action": "passive", "datasources": ["wayback"]}
        self.fake_tool("gau", """
case " $* " in *" --providers wayback "*) ;; *) echo "missing providers: $*" >&2; exit 9;; esac
echo 'https://example.com/a?x=1'
""")
        proc = self.run_wrapper(["gau", "--target", "example.com"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.api.requests[1]["body"]["assets"][0]["url"], "https://example.com/a?x=1")

        self.api.requests.clear()
        self.fake_tool("waybackurls", "echo 'https://example.com/old'")
        proc = self.run_wrapper(["waybackurls", "--target", "example.com"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.api.requests[1]["body"]["assets"][0]["url"], "https://example.com/old")

        self.api.requests.clear()
        self.api.authorize_response = self.http_auth("active")
        self.fake_tool("sqlmap", """
echo "Parameter: id (GET)"
echo "Type: boolean-based blind"
echo "back-end DBMS is MySQL; the parameter id is vulnerable"
""")
        proc = self.run_wrapper(["sqlmap", "--target", "https://example.com/item?id=1", "--param", "id"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        ingest = self.api.requests[1]["body"]
        self.assertEqual(ingest["assets"], [])
        self.assertIn("sqlmap candidate", ingest["facts"][0]["summary"])

    def test_invalid_timeout_returns_json_error(self):
        self.api.authorize_response = {"allowed": True, "action": "passive", "datasources": ["crtsh"]}
        self.fake_tool("subfinder", "exit 9")
        proc = self.run_wrapper(["subfinder", "--target", "example.com"], {"ARTEX_TOOL_TIMEOUT": "not-a-number"})
        self.assertEqual(proc.returncode, 2)
        out = json.loads(proc.stdout)
        self.assertFalse(out["ok"])
        self.assertIn("TIMEOUT", out["error"])

    def test_production_ignores_api_url_and_dir_env_overrides(self):
        # The production script has no env override hook: API URL/bin dir/wordlist
        # env vars are ignored and never redirect the token to the mock server.
        proc = self.run_wrapper(
            ["subfinder", "--target", "example.com"],
            extra_env={"ARTEX_API_URL": f"http://127.0.0.1:{self.api.port}", "ARTEX_TOOL_BIN_DIR": str(self.bindir)},
            direct=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(len(self.api.requests), 0)
        out = json.loads(proc.stdout)
        self.assertFalse(out["ok"])

    def test_wordlist_env_override_is_ignored(self):
        self.api.authorize_response = self.http_auth("active")
        self.fake_tool("ffuf", "exit 0")
        proc = self.run_wrapper(
            ["ffuf", "--target", "https://example.com", "--wordlist", "passwd"],
            extra_env={"ARTEX_WORDLIST_DIR": "/etc"},
        )
        self.assertEqual(proc.returncode, 4)
        out = json.loads(proc.stdout)
        self.assertIn("wordlist not found", out["error"])
        self.assertEqual(len(self.api.requests), 1)

    def test_ffuf_puts_fuzz_in_path_before_query(self):
        self.api.authorize_response = self.http_auth("active")
        (self.wordlist_dir / "common.txt").write_text("admin\n", encoding="utf-8")
        self.fake_tool("ffuf", """
u=""; o=""
while [ $# -gt 0 ]; do
  case "$1" in -u) u="$2"; shift 2;; -o) o="$2"; shift 2;; *) shift;; esac
done
[ "$u" = "https://example.com/search/FUZZ?q=1" ] || { echo "bad target $u" >&2; exit 9; }
printf '{"results":[]}' > "$o"
""")
        proc = self.run_wrapper(["ffuf", "--target", "https://example.com/search?q=1", "--wordlist", "common.txt"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.api.requests[0]["body"]["target"], "https://example.com/search/FUZZ?q=1")


if __name__ == "__main__":
    unittest.main()
