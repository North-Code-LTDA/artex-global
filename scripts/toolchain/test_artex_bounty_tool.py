#!/usr/bin/env python3
"""Offline isolated tests for artex-bounty-tool (mock API; no local binaries).

P4.1/P1.3: the wrapper no longer runs recon binaries locally. It asks the
server-side /api/toolchain/exec endpoint (through the sandbox loopback broker)
to execute pinned tools and then parses/ingests structured output.
"""
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

SCRIPT = str(Path(__file__).resolve().parent / "artex-bounty-tool")
PROXY = "http://127.0.0.1:9999"

# Offline tests load the wrapper as a Python module in a child process and patch
# ONLY the fixed fallback API constant; the production script has no env override
# for bin/template/wordlist paths (those no longer exist client-side).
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
        self.exec_mode = "ok"
        self.exec_stdout = ""
        self.exec_stderr = ""
        self.exec_exit = 0
        self.exec_timed_out = False
        self.exec_extra = {}
        self.requests = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n)
                try:
                    body = json.loads(raw.decode("utf-8"))
                except Exception:
                    body = {}
                outer.requests.append({
                    "path": self.path,
                    "token": self.headers.get("X-ARTEX-Tool-Token"),
                    "body": body,
                })
                if self.path == "/api/toolchain/authorize":
                    resp = outer.authorize_response
                elif self.path == "/api/toolchain/exec":
                    resp = {
                        "ok": not outer.exec_timed_out and outer.exec_exit == 0,
                        "stdout": outer.exec_stdout,
                        "stderr": outer.exec_stderr,
                        "exit_code": outer.exec_exit,
                        "timed_out": outer.exec_timed_out,
                    }
                    resp.update(outer.exec_extra)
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
        self.api = MockAPI()

    def tearDown(self):
        self.api.close()
        self.tmp.cleanup()

    def run_wrapper(self, args, extra_env=None, overrides=None, direct=False):
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "ARTEX_TOOL_TOKEN": "test-token",
            "ARTEX_TASK_ID": "7",
            "ARTEX_INTENT_ID": "11",
            "ARTEX_TOOL_TIMEOUT": "10",
            "ARTEX_TOOL_API_URL": f"http://127.0.0.1:{self.api.port}",
        }
        if extra_env:
            env.update(extra_env)
            for k, v in list(env.items()):
                if v is None:
                    env.pop(k, None)
        if direct:
            return subprocess.run([sys.executable, SCRIPT] + args, env=env, capture_output=True, text=True, timeout=30)
        cfg = {"PROD_API_URL": f"http://127.0.0.1:{self.api.port}"}
        if overrides:
            cfg.update(overrides)
        cmd = [sys.executable, "-c", HARNESS, SCRIPT, json.dumps(cfg)] + args
        return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=30)

    def paths(self):
        return [r["path"] for r in self.api.requests]

    def test_subfinder_sends_exec_and_ingests_assets(self):
        self.api.exec_stdout = '{"host":"a.example.com","source":"crtsh"}\n{"host":"b.example.com","source":"crtsh"}\n'
        proc = self.run_wrapper(["subfinder", "--target", "example.com"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        out = json.loads(proc.stdout)
        self.assertTrue(out["ok"])
        self.assertEqual(out["assets"], 2)
        self.assertEqual(self.paths(), ["/api/toolchain/authorize", "/api/toolchain/exec", "/api/toolchain/ingest"])
        self.assertEqual(self.api.requests[0]["token"], "test-token")
        self.assertEqual(self.api.requests[0]["body"], {"task_id": 7, "intent_id": 11, "tool": "subfinder", "target": "example.com"})
        exec_req = self.api.requests[1]["body"]
        self.assertEqual(exec_req["task_id"], 7)
        self.assertEqual(exec_req["intent_id"], 11)
        self.assertEqual(exec_req["tool"], "subfinder")
        self.assertEqual(exec_req["target"], "example.com")
        self.assertEqual(exec_req["timeout"], 10)
        self.assertEqual(exec_req["datasources"], ["crtsh"])
        ingest = self.api.requests[2]["body"]
        self.assertEqual({a["domain"] for a in ingest["assets"]}, {"a.example.com", "b.example.com"})
        self.assertEqual(len(ingest["facts"]), 1)

    def test_token_header_is_optional_in_broker_mode(self):
        # Sandbox env has no ARTEX_TOOL_TOKEN; the loopback facade injects it.
        self.api.exec_stdout = '{"host":"a.example.com"}\n'
        proc = self.run_wrapper(["subfinder", "--target", "example.com"], extra_env={"ARTEX_TOOL_TOKEN": None})
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.paths(), ["/api/toolchain/authorize", "/api/toolchain/exec", "/api/toolchain/ingest"])
        self.assertIsNone(self.api.requests[0]["token"])
        self.assertIsNone(self.api.requests[2]["token"])

    def test_denied_authorization_never_executes_tool(self):
        self.api.authorize_response = {"allowed": False, "reason": "outside scope"}
        proc = self.run_wrapper(["subfinder", "--target", "example.com"])
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(self.paths(), ["/api/toolchain/authorize"])
        self.assertIn("outside scope", json.loads(proc.stdout)["error"])

    def test_exec_nonzero_and_timeout_return_json_errors(self):
        self.api.authorize_response = {"allowed": True, "action": "http"}
        self.api.exec_exit = 2
        self.api.exec_stderr = "boom failed"
        proc = self.run_wrapper(["httpx", "--target", "https://example.com"])
        self.assertEqual(proc.returncode, 4)
        out = json.loads(proc.stdout)
        self.assertFalse(out["ok"])
        self.assertIn("exit", out["error"].lower())
        self.assertEqual(self.paths(), ["/api/toolchain/authorize", "/api/toolchain/exec"])

        self.api.requests.clear()
        self.api.exec_timed_out = True
        self.api.exec_exit = 0
        proc = self.run_wrapper(["httpx", "--target", "https://example.com"])
        self.assertEqual(proc.returncode, 4)
        self.assertIn("timed out", json.loads(proc.stdout)["error"].lower())

    def test_httpx_parses_stdout_services(self):
        self.api.authorize_response = {"allowed": True, "action": "http"}
        self.api.exec_stdout = '{"url":"https://example.com/login","status_code":200,"title":"Login","tech":["nginx"]}\n'
        proc = self.run_wrapper(["httpx", "--target", "https://example.com"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        ingest = self.api.requests[2]["body"]
        self.assertEqual(ingest["assets"][0]["url"], "https://example.com/login")
        self.assertEqual(ingest["assets"][0]["status_code"], 200)
        self.assertNotIn("proxy", self.api.requests[1]["body"])

    def test_ffuf_wordlist_traversal_rejected_before_exec(self):
        self.api.authorize_response = {"allowed": True, "action": "active"}
        proc = self.run_wrapper(["ffuf", "--target", "https://example.com", "--wordlist", "../etc/passwd"])
        self.assertEqual(proc.returncode, 2)
        self.assertFalse(json.loads(proc.stdout)["ok"])
        self.assertEqual(self.paths(), ["/api/toolchain/authorize"])

    def test_ffuf_sends_wordlist_and_parses_json_stdout(self):
        self.api.authorize_response = {"allowed": True, "action": "active"}
        self.api.exec_stdout = '{"results":[{"url":"https://example.com/admin","status":200}]}'
        proc = self.run_wrapper(["ffuf", "--target", "https://example.com", "--wordlist", "common.txt"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.api.requests[0]["body"]["target"], "https://example.com/FUZZ")
        exec_req = self.api.requests[1]["body"]
        self.assertEqual(exec_req["target"], "https://example.com/FUZZ")
        self.assertEqual(exec_req["wordlist"], "common.txt")
        ingest = self.api.requests[2]["body"]
        self.assertEqual(ingest["assets"][0]["url"], "https://example.com/admin")
        self.assertEqual(ingest["assets"][0]["status_code"], 200)

    def test_ffuf_malformed_url_returns_json_without_traceback(self):
        proc = self.run_wrapper(["ffuf", "--target", "http://[::1", "--wordlist", "common.txt"])
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("Traceback", proc.stdout + proc.stderr)
        out = json.loads(proc.stdout)
        self.assertFalse(out["ok"])
        self.assertEqual(self.paths(), [])

    def test_ffuf_puts_fuzz_in_path_before_query(self):
        self.api.authorize_response = {"allowed": True, "action": "active"}
        self.api.exec_stdout = '{"results":[]}'
        proc = self.run_wrapper(["ffuf", "--target", "https://example.com/search?q=1", "--wordlist", "common.txt"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.api.requests[0]["body"]["target"], "https://example.com/search/FUZZ?q=1")
        self.assertEqual(self.api.requests[1]["body"]["target"], "https://example.com/search/FUZZ?q=1")

    def test_nuclei_emits_leads_as_facts_only(self):
        self.api.authorize_response = {"allowed": True, "action": "active"}
        self.api.exec_stdout = '{"template-id":"tech-detect","info":{"severity":"info"},"matched-at":"https://example.com/"}\n'
        proc = self.run_wrapper(["nuclei", "--target", "https://example.com"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        ingest = self.api.requests[2]["body"]
        self.assertEqual(ingest["assets"], [])
        self.assertEqual(len(ingest["facts"]), 1)
        self.assertIn("NOT confirmed", ingest["facts"][0]["summary"])

    def test_katana_gau_wayback_dnsx_sqlmap_payloads_and_parse(self):
        self.api.authorize_response = {"allowed": True, "action": "http"}
        self.api.exec_stdout = '{"endpoint":"https://example.com/api","method":"POST"}\n'
        proc = self.run_wrapper(["katana", "--target", "https://example.com", "--depth", "9"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.api.requests[1]["body"]["depth"], 3)
        self.assertEqual(self.api.requests[2]["body"]["assets"][0]["method"], "POST")

        self.api.requests.clear()
        self.api.authorize_response = {"allowed": True, "action": "passive", "datasources": ["wayback"]}
        self.api.exec_stdout = "https://example.com/a?x=1\n"
        proc = self.run_wrapper(["gau", "--target", "example.com"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.api.requests[1]["body"]["datasources"], ["wayback"])
        self.assertEqual(self.api.requests[2]["body"]["assets"][0]["url"], "https://example.com/a?x=1")

        self.api.requests.clear()
        self.api.exec_stdout = "https://example.com/old\n"
        proc = self.run_wrapper(["waybackurls", "--target", "example.com"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.api.requests[1]["body"]["datasources"], ["wayback"])

        self.api.requests.clear()
        self.api.authorize_response = {"allowed": True, "action": "dns", "rate_limit": 3}
        self.api.exec_stdout = '{"host":"example.com","a":["203.0.113.10"]}\n'
        proc = self.run_wrapper(["dnsx", "--target", "example.com", "--record", "a"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.api.requests[1]["body"]["record"], "a")
        ingest = self.api.requests[2]["body"]
        self.assertEqual(ingest["assets"][0]["record_type"], "A")
        self.assertEqual(ingest["assets"][0]["record_value"], ["203.0.113.10"])

        self.api.requests.clear()
        self.api.authorize_response = {"allowed": True, "action": "active"}
        self.api.exec_stdout = (
            "Parameter: id (GET)\nType: boolean-based blind\n"
            "back-end DBMS is MySQL; the parameter id is vulnerable\n"
        )
        proc = self.run_wrapper(["sqlmap", "--target", "https://example.com/item?id=1", "--param", "id"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.api.requests[1]["body"]["param"], "id")
        ingest = self.api.requests[2]["body"]
        self.assertEqual(ingest["assets"], [])
        self.assertIn("sqlmap candidate", ingest["facts"][0]["summary"])

    def test_dalfox_parses_leads_only_and_payload(self):
        self.api.authorize_response = {"allowed": True, "action": "active"}
        self.api.exec_stdout = '{"findings":[{"inject_type":"DOM-XSS","data":"https://example.com/search?q=1","payload":"<script>alert(1)</script>","severity":"Medium"}],"meta":{"findings_count":1}}\n'
        proc = self.run_wrapper(["dalfox", "--target", "https://example.com/search?q=1"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.paths(), ["/api/toolchain/authorize", "/api/toolchain/exec", "/api/toolchain/ingest"])
        exec_req = self.api.requests[1]["body"]
        self.assertEqual(exec_req["tool"], "dalfox")
        self.assertEqual(exec_req["target"], "https://example.com/search?q=1")
        self.assertEqual(set(exec_req), {"task_id", "intent_id", "tool", "target", "timeout"})
        self.assertNotIn("proxy", json.dumps(exec_req).lower())
        ingest = self.api.requests[2]["body"]
        self.assertEqual(ingest["assets"], [])
        self.assertEqual(len(ingest["facts"]), 1)
        self.assertIn("NOT confirmed", ingest["facts"][0]["summary"])
        self.assertIn("DOM-XSS", ingest["facts"][0]["detail"])

    def test_arjun_parses_params_into_endpoint_asset(self):
        self.api.authorize_response = {"allowed": True, "action": "active"}
        self.api.exec_stdout = '{"https://example.com/api":{"params":{"GET":["id","sort"],"POST":[]}}}'
        proc = self.run_wrapper(["arjun", "--target", "https://example.com/api"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        exec_req = self.api.requests[1]["body"]
        self.assertEqual(exec_req["tool"], "arjun")
        self.assertEqual(exec_req["target"], "https://example.com/api")
        self.assertEqual(set(exec_req), {"task_id", "intent_id", "tool", "target", "timeout"})
        self.assertNotIn("proxy", json.dumps(exec_req).lower())
        ingest = self.api.requests[2]["body"]
        self.assertEqual(ingest["assets"][0]["url"], "https://example.com/api")
        self.assertEqual(ingest["assets"][0]["params"], ["id", "sort"])
        self.assertIn("arjun", ingest["facts"][0]["summary"])

    def test_dalfox_arjun_malformed_url_json_without_traceback(self):
        for tool in ("dalfox", "arjun"):
            proc = self.run_wrapper([tool, "--target", "http://[::1"])
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertNotIn("Traceback", proc.stdout + proc.stderr)
            out = json.loads(proc.stdout)
            self.assertFalse(out["ok"])
            self.assertEqual(self.paths(), [])

    def test_dalfox_arjun_active_opt_in_denied_fails_closed(self):
        self.api.authorize_response = {
            "allowed": False,
            "reason": "active tool wrappers are disabled for this mode/engagement: dalfox",
        }
        proc = self.run_wrapper(["dalfox", "--target", "https://example.com/"])
        self.assertEqual(proc.returncode, 3)
        out = json.loads(proc.stdout)
        self.assertFalse(out["ok"])
        self.assertIn("active tool wrappers are disabled", out["error"])
        self.assertEqual(self.paths(), ["/api/toolchain/authorize"])

        self.api.requests.clear()
        proc = self.run_wrapper(["arjun", "--target", "https://example.com/api"])
        self.assertEqual(proc.returncode, 3)
        self.assertFalse(json.loads(proc.stdout)["ok"])
        self.assertEqual(self.paths(), ["/api/toolchain/authorize"])

    def test_http_url_with_credentials_rejected_before_api(self):
        proc = self.run_wrapper(["arjun", "--target", "https://user:pass@example.com/api"])
        self.assertEqual(proc.returncode, 2)
        self.assertFalse(json.loads(proc.stdout)["ok"])
        self.assertEqual(self.paths(), [])

    def test_invalid_timeout_returns_json_error(self):
        self.api.authorize_response = {"allowed": True, "action": "passive", "datasources": ["crtsh"]}
        proc = self.run_wrapper(["subfinder", "--target", "example.com"], {"ARTEX_TOOL_TIMEOUT": "not-a-number"})
        self.assertEqual(proc.returncode, 2)
        out = json.loads(proc.stdout)
        self.assertFalse(out["ok"])
        self.assertIn("TIMEOUT", out["error"])
        self.assertEqual(self.paths(), ["/api/toolchain/authorize"])

    def test_api_url_override_must_be_loopback(self):
        proc = self.run_wrapper(
            ["subfinder", "--target", "example.com"],
            extra_env={"ARTEX_TOOL_API_URL": "http://evil.example:8080"},
        )
        self.assertEqual(proc.returncode, 3)
        self.assertFalse(json.loads(proc.stdout)["ok"])
        self.assertEqual(self.paths(), [])

    def test_legacy_env_api_url_and_bin_dir_are_ignored(self):
        # Production ignores non-sanctioned env overrides (bin dirs no longer
        # exist client-side; legacy ARTEX_API_URL is not used).
        proc = self.run_wrapper(
            ["subfinder", "--target", "example.com"],
            extra_env={
                "ARTEX_TOOL_API_URL": "http://127.0.0.1:1",
                "ARTEX_API_URL": f"http://127.0.0.1:{self.api.port}",
                "ARTEX_TOOL_BIN_DIR": str(self.dir / "bin"),
            },
        )
        # Unreachable loopback API URL fails without falling back to ARTEX_API_URL.
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(self.paths(), [])
        out = json.loads(proc.stdout)
        self.assertFalse(out["ok"])


    def test_p12_ad_network_wrappers_json_and_vault_refs(self):
        self.api.authorize_response = {"allowed": True, "action": "ad"}
        self.api.exec_extra = {
            "parsed": {"host_count": 1, "hosts": [{"address": "10.0.0.5", "ports": [{"port": 80, "state": "open"}]}]}
        }
        proc = self.run_wrapper([
            "nmap", "--target", "10.0.0.5", "--ports", "80,443",
            "--service-detect", "--scripts", "smb-os-discovery",
        ])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        out = json.loads(proc.stdout)
        self.assertTrue(out["ok"])
        self.assertEqual(out["tool"], "nmap")
        self.assertEqual(out["parsed"]["host_count"], 1)
        self.assertNotIn("/api/toolchain/ingest", self.paths())
        self.assertEqual(self.paths(), ["/api/toolchain/authorize", "/api/toolchain/exec"])
        self.assertEqual(self.api.requests[0]["body"]["action"] if "action" in self.api.requests[0]["body"] else "ad", "ad")
        auth_body = self.api.requests[0]["body"]
        self.assertEqual((auth_body["tool"], auth_body["target"]), ("nmap", "10.0.0.5"))
        exec_body = self.api.requests[1]["body"]
        self.assertEqual(exec_body["tool"], "nmap")
        self.assertEqual(exec_body["ports"], "80,443")
        self.assertTrue(exec_body["service_detect"])
        self.assertEqual(exec_body["scripts"], "smb-os-discovery")

        self.api.requests.clear()
        self.api.exec_stdout = "Administrator:500:..."
        proc = self.run_wrapper([
            "impacket", "--script", "secretsdump", "--target", "10.0.0.5",
            "--username", "alice", "--domain", "CORP", "--dc-ip", "10.0.0.1",
            "--password-ref", "vault://task/7/ad-pass",
        ])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        out = json.loads(proc.stdout)
        self.assertTrue(out["ok"])
        self.assertEqual(out["tool"], "impacket")
        exec_body = self.api.requests[1]["body"]
        self.assertEqual(exec_body["secrets"], {"password": "vault://task/7/ad-pass"})
        self.assertEqual(exec_body["script"], "secretsdump")
        self.assertEqual(exec_body["username"], "alice")
        self.assertEqual(exec_body["domain"], "CORP")
        self.assertEqual(exec_body["dc_ip"], "10.0.0.1")
        self.assertNotIn("password", exec_body)
        self.assertNotIn("vault://task/7/ad-pass", proc.stderr)

        self.api.requests.clear()
        self.api.exec_extra = {"artifacts": [{"name": "corp.zip", "path": "artifacts/corp.zip", "size": 12, "sha256": "ab"}]}
        proc = self.run_wrapper([
            "bloodhound", "--target", "10.0.0.1", "--domain", "CORP",
            "--username", "alice", "--password-ref", "vault://task/7/ad-pass",
        ])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["artifacts"][0]["path"], "artifacts/corp.zip")
        self.assertEqual(self.api.requests[1]["body"]["tool"], "bloodhound")
        self.assertEqual(self.api.requests[1]["body"]["secrets"], {"password": "vault://task/7/ad-pass"})

    def test_p12_ad_wrapper_rejects_non_vault_refs_and_urls(self):
        self.api.authorize_response = {"allowed": True, "action": "ad"}
        proc = self.run_wrapper([
            "nxc", "--protocol", "smb", "--target", "10.0.0.5",
            "--username", "alice", "--password-ref", "https://plaintext.example/pw",
        ])
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("/api/toolchain/exec", self.paths())
        self.assertIn("vault://", proc.stdout)
        self.api.requests.clear()
        proc = self.run_wrapper(["nmap", "--target", "http://10.0.0.5/x"])
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(self.paths(), [])


if __name__ == "__main__":
    unittest.main()
