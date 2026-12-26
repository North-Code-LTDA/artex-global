package server

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

type p41RunnerCapture struct {
	req        sandbox.ExecRequest
	rawBody    string
	grant      sandbox.Grant
	grantMode  os.FileMode
	grantFound bool
	proxyCode  int
}

func startFakeSandboxRunner(t *testing.T, socket, grantsDir string, s *Server, host string) <-chan p41RunnerCapture {
	t.Helper()
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		t.Fatal(err)
	}
	capt := make(chan p41RunnerCapture, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/exec", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var cap p41RunnerCapture
		cap.rawBody = string(raw)
		_ = json.Unmarshal(raw, &cap.req)
		grantPath := filepath.Join(grantsDir, cap.req.RunID+".json")
		if info, err := os.Lstat(grantPath); err == nil {
			cap.grantFound = true
			cap.grantMode = info.Mode().Perm()
			if b, rerr := os.ReadFile(grantPath); rerr == nil {
				_ = json.Unmarshal(b, &cap.grant)
			}
		}
		// While the run is active, the broker token must authenticate against the
		// real egress proxy (403 policy exclusion, not 407 auth failure).
		if cap.grant.ProxyToken != "" && s != nil && s.egressProxy != nil {
			target := "http://excluded." + host + "/"
			u, _ := url.Parse("http://" + s.egressProxy.Addr())
			u.User = url.UserPassword("task", cap.grant.ProxyToken)
			cl := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u)}}
			if resp, err := cl.Get(target); err == nil {
				cap.proxyCode = resp.StatusCode
				resp.Body.Close()
			}
		}
		res := sandbox.ExecResult{Output: "runner-ok", ExitCode: 0}
		body, _ := json.Marshal(res)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		_, _ = w.Write(body)
		capt <- cap
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return capt
}

func proxyAuthStatus(t *testing.T, s *Server, token, host string) int {
	t.Helper()
	u, _ := url.Parse("http://" + s.egressProxy.Addr())
	u.User = url.UserPassword("task", token)
	cl := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u)}}
	resp, err := cl.Get("http://excluded." + host + "/")
	if err != nil {
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestP41SandboxBrokerGrantsRevocationAndFailClosed(t *testing.T) {
	f := newP4Fixture(t)
	if err := f.pg.SetBool(settingBountyToolchainEnabled, true); err != nil {
		t.Fatal(err)
	}
	dir := testTempDir(t)
	grantsDir := filepath.Join(dir, "grants")
	if err := os.MkdirAll(grantsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "runner.sock")
	f.s.sandboxDir = dir
	f.s.sandboxGrantsDir = grantsDir
	f.s.sandboxSocket = socket
	f.s.sandboxClient = sandbox.NewClient(socket)
	captCh := startFakeSandboxRunner(t, socket, grantsDir, f.s, f.host)

	ctx := agent.WithRunInfo(f.ctx, agent.RunInfo{TaskID: f.taskID, IntentID: 0, EngagementMode: db.EngagementModeBounty})
	res, err := f.s.sandboxExecHook(ctx, agent.SandboxExecRequest{
		Tool: "Bash", Command: "echo hi", WorkingDir: "/app/data/tasks/1/i0", Timeout: 10 * time.Second,
		Env: []string{
			"ARTEX_ENGAGEMENT_MODE=bounty",
			"ARTEX_TOOL_TIMEOUT=10",
			"ARTEX_TOOL_TOKEN=must-not-cross",
			"HTTP_PROXY=http://evil:1",
			"SSL_CERT_FILE=/etc/evil",
			"TOOL_OK=1",
		},
	})
	if err != nil {
		t.Fatalf("sandboxExecHook: %v", err)
	}
	if res.Output != "runner-ok" || res.ExitCode != 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
	cap := <-captCh
	if !cap.grantFound || cap.grantMode != 0o600 {
		t.Fatalf("grant missing or wrong mode: found=%v mode=%o", cap.grantFound, cap.grantMode)
	}
	if cap.grant.TaskID != f.taskID || cap.grant.ProxyToken == "" || cap.grant.ToolToken == "" || cap.grant.CAPEM == "" {
		t.Fatalf("grant contents wrong: %+v", cap.grant)
	}
	if cap.proxyCode != http.StatusForbidden {
		t.Fatalf("active grant token should authenticate to proxy (403 policy exclusion), got %d", cap.proxyCode)
	}
	// Credentials must not be sent over the runner RPC body or child env.
	if strings.Contains(cap.rawBody, cap.grant.ProxyToken) || strings.Contains(cap.rawBody, cap.grant.ToolToken) ||
		strings.Contains(cap.rawBody, "must-not-cross") || strings.Contains(cap.rawBody, "evil") {
		t.Fatalf("secret leaked into sandbox RPC: %s", cap.rawBody)
	}
	envJoined := strings.Join(cap.req.Env, "\n")
	if !strings.Contains(envJoined, "ARTEX_ENGAGEMENT_MODE=bounty") || !strings.Contains(envJoined, "TOOL_OK=1") {
		t.Fatalf("safe env not forwarded: %v", cap.req.Env)
	}
	if cap.req.Command != "echo hi" || cap.req.WorkingDir != "/app/data/tasks/1/i0" {
		t.Fatalf("request fields wrong: %+v", cap.req)
	}
	// Grant file must be cleaned up after the run.
	if _, err := os.Stat(filepath.Join(grantsDir, cap.req.RunID+".json")); !os.IsNotExist(err) {
		t.Fatal("grant file not removed")
	}
	// Proxy credential revoked immediately after run: 407.
	if code := proxyAuthStatus(t, f.s, cap.grant.ProxyToken, f.host); code != http.StatusProxyAuthRequired {
		t.Fatalf("revoked proxy token status = %d, want 407", code)
	}
	// Wrapper token also revoked after run.
	if f.s.validateToolToken(cap.grant.ToolToken, f.taskID, 0) {
		t.Fatal("wrapper token still valid after run revocation")
	}

	// Custom tools (command + script) in bounty are routed through the same
	// sandbox hook, never executed locally in the ARTEX container.
	tc := &actool.ToolContext{WorkingDir: "/app/data/tasks/1/i0"}
	resCmd, err := f.s.runCommandTool(ctx, json.RawMessage(`{"command":"echo custom-{x}","timeout_ms":2000}`), map[string]any{"x": "ok"}, tc)
	if err != nil || resCmd.IsError || !strings.Contains(resCmd.Flatten(), "runner-ok") {
		t.Fatalf("sandboxed custom command failed: res=%+v err=%v", resCmd, err)
	}
	capCmd := <-captCh
	if !strings.Contains(capCmd.req.Command, "custom-'ok'") {
		t.Fatalf("custom command not routed to sandbox runner: %+v", capCmd.req)
	}
	scriptDir := testTempDir(t)
	scriptTC := &actool.ToolContext{WorkingDir: scriptDir}
	resScript, err := f.s.runScriptTool(ctx, "probe", json.RawMessage(`{"code":"print('x')","timeout_ms":2000}`), map[string]any{"id": 42}, scriptTC)
	if err != nil || resScript.IsError || !strings.Contains(resScript.Flatten(), "runner-ok") {
		t.Fatalf("sandboxed custom script failed: res=%+v err=%v", resScript, err)
	}
	capScript := <-captCh
	if !strings.Contains(capScript.req.Command, "probe-") || !strings.Contains(string(capScript.req.Stdin), `"id":42`) {
		t.Fatalf("custom script not routed with stdin: %+v stdin=%s", capScript.req, capScript.req.Stdin)
	}

	// Fail-closed cases: missing socket/client, kill switch, non-bounty ctx.
	f.s.sandboxClient = sandbox.NewClient("")
	if _, err := f.s.sandboxExecHook(ctx, agent.SandboxExecRequest{Command: "id", WorkingDir: "/app/data/tasks/1/i0"}); err == nil {
		t.Fatal("missing sandbox socket must fail closed")
	}
	f.s.sandboxClient = sandbox.NewClient(socket)
	_ = f.pg.SetBool(settingEgressKillSwitch, true)
	if _, err := f.s.sandboxExecHook(ctx, agent.SandboxExecRequest{Command: "id", WorkingDir: "/app/data/tasks/1/i0"}); err == nil {
		t.Fatal("kill switch must block sandbox execution")
	}
	_ = f.pg.SetBool(settingEgressKillSwitch, false)
	// P11: pentest/redteam tasks also route agent execution through the sandbox.
	nonBounty := agent.WithRunInfo(f.ctx, agent.RunInfo{TaskID: f.taskID, EngagementMode: db.EngagementModePentest})
	if resNB, err := f.s.sandboxExecHook(nonBounty, agent.SandboxExecRequest{Command: "id", WorkingDir: "/app/data/tasks/1/i0"}); err != nil || resNB.Output != "runner-ok" {
		t.Fatalf("P11 pentest context must use sandbox broker: res=%+v err=%v", resNB, err)
	}
	<-captCh

	// Worker toolchain env never contains the wrapper token; toolchain authorize
	// never returns a proxy credential; P11 MCP/browser tools require a valid
	// engagement policy/scope and sandbox/proxy routing (no hard block).
	env := f.s.toolchainEnv(f.taskID, 4, db.EngagementModeBounty)
	for _, kv := range env {
		if strings.Contains(kv, "ARTEX_TOOL_TOKEN") || strings.Contains(kv, "TOKEN") {
			t.Fatalf("toolchainEnv leaked token: %v", env)
		}
	}
	if !strings.Contains(strings.Join(env, ";"), "ARTEX_TASK_ID=") {
		t.Fatalf("toolchainEnv missing task id: %v", env)
	}
	_ = f.pg.SetBool(settingBountyNonProxyToolsEnabled, true)
	for _, tool := range []string{"mcp__browser__navigate", "browser_eval", "playwright_click"} {
		if ok, reason, _ := f.s.checkEgress(ctx, tool, json.RawMessage(`{}`)); !ok {
			t.Fatalf("P11 capability tool %s blocked without target (should be sandbox/proxy enforced): %s", tool, reason)
		}
		if ok, _, _ := f.s.checkEgress(ctx, tool, json.RawMessage(`{"url":"https://evil.example/"}`)); ok {
			t.Fatalf("out-of-scope URL via %s allowed", tool)
		}
	}
}

func writeFakeTool(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestP41ToolchainExecServerSideValidationAndScrub(t *testing.T) {
	f := newP4Fixture(t)
	if err := f.pg.SetBool(settingBountyToolchainEnabled, true); err != nil {
		t.Fatal(err)
	}
	_ = f.pg.SetSetting(settingBountyPassiveDatasources, "crtsh,wayback")
	_ = f.pg.SetBool(settingBountyActiveToolsEnabled, true)
	t.Setenv("ANTHROPIC_API_KEY", "server-secret-key")

	binDir := testTempDir(t)
	wlDir := testTempDir(t)
	tplDir := testTempDir(t)
	if err := os.WriteFile(filepath.Join(wlDir, "common.txt"), []byte("admin\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tplDir, "dummy.yaml"), []byte("id: dummy\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeFakeTool(t, binDir, "httpx", `echo "args:$@"; echo "http:$HTTP_PROXY"; echo "secret:${ANTHROPIC_API_KEY:-none}"; echo '{"url":"https://observed.example/x","status_code":200}'`)
	writeFakeTool(t, binDir, "subfinder", `echo "proxy:${HTTP_PROXY:-none}"; echo '{"host":"sub.example.com"}'`)
	writeFakeTool(t, binDir, "ffuf", `out=""; prev=""; for a in "$@"; do if [ "$prev" = "-o" ]; then out="$a"; fi; prev="$a"; done; echo "args:$@"; printf '{"results":[{"url":"https://example/admin","status":200}]}' > "$out"`)
	writeFakeTool(t, binDir, "nuclei", `echo "args:$@"; echo '{"template-id":"tech","info":{"severity":"info"},"matched-at":"https://target/"}'`)
	writeFakeTool(t, binDir, "dnsx", `read h; echo "host:$h"; echo '{"host":"example.com","a":["203.0.113.10"]}'`)
	writeFakeTool(t, binDir, "katana", `echo '{"endpoint":"https://target/api","method":"POST"}'`)
	writeFakeTool(t, binDir, "gau", `echo 'https://target/old'`)
	writeFakeTool(t, binDir, "waybackurls", `echo 'https://target/wb'`)
	writeFakeTool(t, binDir, "sqlmap", `echo "Parameter: id (GET)"; echo "Type: boolean-based blind"; echo "the parameter id is vulnerable"`)

	oldBin, oldWL, oldTpl := toolchainBinDir, toolchainWordlistDir, toolchainTemplatesDir
	toolchainBinDir, toolchainWordlistDir, toolchainTemplatesDir = binDir, wlDir, tplDir
	t.Cleanup(func() { toolchainBinDir, toolchainWordlistDir, toolchainTemplatesDir = oldBin, oldWL, oldTpl })

	tok, err := f.s.toolTokenFor(f.taskID, 0)
	if err != nil {
		t.Fatal(err)
	}
	call := func(body any, token, toolHeader string) (int, map[string]any) {
		t.Helper()
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/api/toolchain/exec", strings.NewReader(string(raw)))
		req.Header.Set("Content-Type", "application/json")
		if toolHeader == "" {
			toolHeader = token
		}
		if toolHeader != "none" {
			req.Header.Set("X-ARTEX-Tool-Token", toolHeader)
		}
		rec := httptest.NewRecorder()
		f.s.toolchainExec(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	// HTTP tool: runs server-side, receives pinned proxy credential in env/args,
	// and the returned stdout has the token scrubbed.
	status, out := call(map[string]any{"task_id": f.taskID, "tool": "httpx", "target": "https://" + f.host + "/login"}, tok, "")
	if status != 200 || out["ok"] != true {
		t.Fatalf("httpx exec failed: %d %v", status, out)
	}
	stdout, _ := out["stdout"].(string)
	if !strings.Contains(stdout, "-u https://"+f.host+"/login") || !strings.Contains(stdout, "[REDACTED]") {
		t.Fatalf("httpx output wrong: %q", stdout)
	}
	if strings.Contains(stdout, "server-secret-key") || strings.Contains(stdout, "secret:server") {
		t.Fatalf("server env secret leaked to tool child: %q", stdout)
	}
	if strings.Contains(stdout, "http://task:") && !strings.Contains(stdout, "http://task:[REDACTED]@") {
		t.Fatalf("proxy token not scrubbed: %q", stdout)
	}
	// FQDN trailing dot in URL remains accepted and normalized for scope checks.
	if _, aout := f.toolRequest(t, f.s.toolchainAuthorize, map[string]any{"task_id": f.taskID, "tool": "httpx", "target": "https://" + f.host + "./"}, tok); aout["allowed"] != true {
		t.Fatalf("trailing-dot FQDN URL denied: %v", aout)
	}
	if code, eout := call(map[string]any{"task_id": f.taskID, "tool": "httpx", "target": "https://" + f.host + "./"}, tok, ""); code != 200 || eout["ok"] != true {
		t.Fatalf("trailing-dot FQDN URL exec failed: %d %v", code, eout)
	}

	// Active tool works when opt-in; ffuf output file is returned as JSON.
	status, out = call(map[string]any{"task_id": f.taskID, "tool": "ffuf", "target": "https://" + f.host + "/FUZZ", "wordlist": "common.txt"}, tok, "")
	if status != 200 || out["ok"] != true || !strings.Contains(out["stdout"].(string), `"results"`) {
		t.Fatalf("ffuf exec failed: %d %v", status, out)
	}
	if code, _ := call(map[string]any{"task_id": f.taskID, "tool": "ffuf", "target": "https://" + f.host + "/FUZZ", "wordlist": "../etc/passwd"}, tok, ""); code != http.StatusForbidden {
		t.Fatalf("ffuf traversal should 403, got %d", code)
	}
	if code, _ := call(map[string]any{"task_id": f.taskID, "tool": "ffuf", "target": "https://" + f.host + "/x", "wordlist": "common.txt"}, tok, ""); code != http.StatusForbidden {
		t.Fatalf("ffuf without FUZZ should 403, got %d", code)
	}

	// Passive tools run without proxy env, only when allowlisted.
	status, out = call(map[string]any{"task_id": f.taskID, "tool": "subfinder", "target": f.host, "datasources": []string{"crtsh"}}, tok, "")
	if status != 200 || !strings.Contains(out["stdout"].(string), "proxy:none") {
		t.Fatalf("subfinder exec should have no proxy env: %d %v", status, out)
	}
	if code, _ := call(map[string]any{"task_id": f.taskID, "tool": "subfinder", "target": f.host, "datasources": []string{"shodan"}}, tok, ""); code != http.StatusForbidden {
		t.Fatalf("unlisted passive datasource should 403, got %d", code)
	}
	status, out = call(map[string]any{"task_id": f.taskID, "tool": "dnsx", "target": f.host, "record": "a"}, tok, "")
	if status != 200 || !strings.Contains(out["stdout"].(string), "host:"+f.host) {
		t.Fatalf("dnsx exec failed: %d %v", status, out)
	}
	// Multi-line/whitespace/option-injection targets must be rejected by both
	// authorize and exec (dnsx reads stdin lines natively).
	badHosts := []string{
		"evil.example\n" + f.host,
		f.host + "\r\nevil.example",
		"evil.example " + f.host,
		f.host + "\tevil.example",
		"-d " + f.host,
		"evil.example," + f.host,
		"https://" + f.host + "\n",
		"evil.example:443." + f.host,
		"evil.example:443." + f.host + ".example",
		f.host + ":443",
		"_x." + f.host,
		"a..b." + f.host,
		"a." + strings.Repeat("b", 64) + "." + f.host,
		"[]",
		"-d" + f.host,
	}
	for _, bad := range badHosts {
		if _, aout := f.toolRequest(t, f.s.toolchainAuthorize, map[string]any{"task_id": f.taskID, "tool": "dnsx", "target": bad}, tok); aout["allowed"] != false {
			t.Fatalf("authorize accepted malformed DNS target %q: %v", bad, aout)
		}
		if code, eout := call(map[string]any{"task_id": f.taskID, "tool": "dnsx", "target": bad, "record": "a"}, tok, ""); code == 200 {
			t.Fatalf("exec accepted malformed DNS target %q: %v", bad, eout)
		}
	}
	if _, aout := f.toolRequest(t, f.s.toolchainAuthorize, map[string]any{"task_id": f.taskID, "tool": "dnsx", "target": f.host}, tok); aout["allowed"] != true {
		t.Fatalf("valid DNS target denied: %v", aout)
	}
	status, out = call(map[string]any{"task_id": f.taskID, "tool": "nuclei", "target": "https://" + f.host + "/"}, tok, "")
	if status != 200 || !strings.Contains(out["stdout"].(string), tplDir) {
		t.Fatalf("nuclei exec failed: %d %v", status, out)
	}
	// Missing templates dir denies.
	if err := os.Rename(tplDir, tplDir+".off"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Rename(tplDir+".off", tplDir) })
	if code, _ := call(map[string]any{"task_id": f.taskID, "tool": "nuclei", "target": "https://" + f.host + "/"}, tok, ""); code != http.StatusForbidden {
		t.Fatalf("missing nuclei templates should 403, got %d", code)
	}

	// Scope/flags/auth/killSwitch.
	if code, _ := call(map[string]any{"task_id": f.taskID, "tool": "httpx", "target": "https://evil.example/"}, tok, ""); code != http.StatusForbidden {
		t.Fatalf("out-of-scope should 403, got %d", code)
	}
	if code, _ := call(map[string]any{"task_id": f.taskID, "tool": "httpx", "target": "https://" + f.host + "/"}, "bad", "bad"); code != http.StatusUnauthorized {
		t.Fatalf("bad token should 401, got %d", code)
	}
	if code, _ := call(map[string]any{"task_id": f.taskID, "tool": "httpx", "target": "https://" + f.host + "/", "extra": 1}, tok, ""); code != http.StatusBadRequest {
		t.Fatalf("unknown field should 400, got %d", code)
	}
	_ = f.pg.SetBool(settingBountyActiveToolsEnabled, false)
	if code, _ := call(map[string]any{"task_id": f.taskID, "tool": "ffuf", "target": "https://" + f.host + "/FUZZ", "wordlist": "common.txt"}, tok, ""); code != http.StatusForbidden {
		t.Fatalf("active tool without opt-in should 403, got %d", code)
	}
	_ = f.pg.SetBool(settingEgressKillSwitch, true)
	if code, _ := call(map[string]any{"task_id": f.taskID, "tool": "httpx", "target": "https://" + f.host + "/"}, tok, ""); code != http.StatusForbidden {
		t.Fatalf("kill switch should 403, got %d", code)
	}
	_ = f.pg.SetBool(settingEgressKillSwitch, false)
	_ = f.pg.SetBool(settingBountyToolchainEnabled, false)
	if code, _ := call(map[string]any{"task_id": f.taskID, "tool": "httpx", "target": "https://" + f.host + "/"}, tok, ""); code != http.StatusForbidden {
		t.Fatalf("toolchain disabled should 403, got %d", code)
	}
}

func TestP41BountyFetchUsesPinnedProxyOnly(t *testing.T) {
	f := newP4Fixture(t)
	// Allow the loopback upstream address in the test Company scope (the
	// policy still pins the real target IP and rejects other forbidden IPs).
	if _, _, _, errs := f.pg.Companies().AddScope(f.company, []string{"127.0.0.1/32"}, "p41 local upstream"); len(errs) > 0 {
		t.Fatalf("AddScope 127/32: %v", errs)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<html><body><!-- note --><h1>Hello</h1><script src=\"/app.js\"></script></body></html>")
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	port := u.Port()
	f.s.egressResolver = fakeEgressResolver{
		f.host:         {net.ParseIP("127.0.0.1")},
		"out.example":  {net.ParseIP("127.0.0.1")},
		"evil.example": {net.ParseIP("192.0.2.1")},
	}
	ctx := agent.WithRunInfo(f.ctx, agent.RunInfo{TaskID: f.taskID, EngagementMode: db.EngagementModeBounty})
	out, err := f.s.agentBountyFetch(ctx, agent.SandboxFetchRequest{URL: "http://" + f.host + ":" + port + "/", Extract: true})
	if err != nil || !strings.Contains(out, "Hello") || !strings.Contains(out, "Recon extract") {
		t.Fatalf("pinned fetch failed: out=%q err=%v", out, err)
	}
	httpToolRes, err := f.s.runHTTPTool(ctx, json.RawMessage(`{"method":"GET","url":"http://`+f.host+`:`+port+`/custom"}`), map[string]any{}, nil)
	if err != nil || httpToolRes.IsError || !strings.Contains(httpToolRes.Flatten(), `"status":200`) {
		t.Fatalf("sandboxed custom HTTP tool failed: res=%+v err=%v", httpToolRes, err)
	}
	blockedOut, err := f.s.agentBountyFetch(ctx, agent.SandboxFetchRequest{URL: "http://evil.example:" + port + "/"})
	if err != nil {
		if !strings.Contains(err.Error(), "failed") {
			t.Fatalf("unexpected out-of-scope error: %v", err)
		}
	} else if !strings.Contains(blockedOut, "403") || strings.Contains(blockedOut, "Hello") {
		t.Fatalf("out-of-scope fetch should be 403 without upstream content: %q", blockedOut)
	}
	// Kill switch fails closed without dialing upstream.
	_ = f.pg.SetBool(settingEgressKillSwitch, true)
	if _, err := f.s.agentBountyFetch(ctx, agent.SandboxFetchRequest{URL: "http://" + f.host + ":" + port + "/"}); err == nil {
		t.Fatal("kill switch did not block fetch")
	}
	_ = f.pg.SetBool(settingEgressKillSwitch, false)
	// P11: pentest/redteam fetch also uses the pinned egress proxy (never direct).
	if out, err := f.s.agentBountyFetch(agent.WithRunInfo(f.ctx, agent.RunInfo{TaskID: f.taskID, EngagementMode: db.EngagementModePentest}), agent.SandboxFetchRequest{URL: "http://" + f.host + ":" + port + "/"}); err != nil || !strings.Contains(out, "Hello") {
		t.Fatalf("P11 pentest pinned fetch failed: out=%q err=%v", out, err)
	}
}

func TestP41UploadPermissionsAndSecureWorkRoots(t *testing.T) {
	dataDir := testTempDir(t)
	legacyTask := filepath.Join(dataDir, "tasks", "9")
	legacySession := filepath.Join(dataDir, "sessions", "conv-9")
	for _, d := range []string{legacyTask, legacySession} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(legacyTask, "artifact.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	secureSandboxWorkRoots(dataDir)
	for _, root := range []string{filepath.Join(dataDir, "tasks"), filepath.Join(dataDir, "sessions")} {
		fi, err := os.Stat(root)
		if err != nil || fi.Mode().Perm() != 0o711 {
			t.Fatalf("work root %s mode=%v err=%v, want 0711", root, fi.Mode().Perm(), err)
		}
	}
	for _, child := range []string{legacyTask, legacySession} {
		fi, err := os.Stat(child)
		if err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("legacy child %s mode=%v err=%v, want 0700", child, fi.Mode().Perm(), err)
		}
	}

	// saveUpload must create 0600 files and refuse symlinks (O_NOFOLLOW).
	mkHdr := func() *multipart.FileHeader {
		t.Helper()
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, err := mw.CreateFormFile("file", "note.txt")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fw.Write([]byte("upload-data"))
		if err := mw.Close(); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		if err := req.ParseMultipartForm(1 << 20); err != nil {
			t.Fatal(err)
		}
		return req.MultipartForm.File["file"][0]
	}
	upDir := filepath.Join(dataDir, "tasks", "7", "uploads")
	if err := os.MkdirAll(upDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(upDir, "note.txt")
	if err := saveUpload(mkHdr(), dest); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dest)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("upload mode=%v err=%v, want 0600", fi.Mode().Perm(), err)
	}
	target := filepath.Join(dataDir, "target.txt")
	if err := os.WriteFile(target, []byte("orig"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(upDir, "link.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := saveUpload(mkHdr(), link); err == nil {
		t.Fatal("saveUpload followed a symlink")
	}
	if b, _ := os.ReadFile(target); string(b) != "orig" {
		t.Fatalf("symlink target overwritten: %q", b)
	}
}
