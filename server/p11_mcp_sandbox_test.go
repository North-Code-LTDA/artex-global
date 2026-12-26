package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

type fakeSessionRunner struct {
	mu       sync.Mutex
	sessions map[string]*fakeSession
	starts   chan fakeSessionStart
	socket   string
	grants   string
	server   *http.Server
}

type fakeSession struct {
	req     sandbox.SessionStartRequest
	grant   sandbox.Grant
	grantOK bool
	done    chan struct{}
	closed  chan struct{}
	conn    net.Conn
}

type fakeSessionStart struct {
	req     sandbox.SessionStartRequest
	grant   sandbox.Grant
	grantOK bool
	rawReq  string
}

func startFakeSessionRunner(t *testing.T, dir, grants string) *fakeSessionRunner {
	t.Helper()
	socket := filepath.Join(dir, "runner.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		t.Fatal(err)
	}
	fr := &fakeSessionRunner{sessions: map[string]*fakeSession{}, starts: make(chan fakeSessionStart, 4), socket: socket, grants: grants}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/session/start", func(w http.ResponseWriter, r *http.Request) {
		var req sandbox.SessionStartRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		grantPath := filepath.Join(grants, req.RunID+".json")
		info, err := os.Lstat(grantPath)
		if err != nil || info.Mode().Perm()&0o077 != 0 {
			http.Error(w, fmt.Sprintf("grant missing/bad mode: %v", err), 403)
			return
		}
		raw, err := os.ReadFile(grantPath)
		_ = os.Remove(grantPath)
		if err != nil {
			http.Error(w, "grant unreadable", 403)
			return
		}
		var g sandbox.Grant
		if err := json.Unmarshal(raw, &g); err != nil {
			http.Error(w, "grant invalid", 403)
			return
		}
		id := fmt.Sprintf("%032x", len(fr.sessions)+1)
		sess := &fakeSession{req: req, grant: g, grantOK: true, done: make(chan struct{}), closed: make(chan struct{})}
		fr.mu.Lock()
		fr.sessions[id] = sess
		fr.mu.Unlock()
		rawReq, _ := json.Marshal(req)
		fr.starts <- fakeSessionStart{req: req, grant: g, grantOK: true, rawReq: string(rawReq)}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(sandbox.SessionStartResponse{SessionID: id})
	})
	mux.HandleFunc("/v1/session/attach", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		fr.mu.Lock()
		sess := fr.sessions[id]
		fr.mu.Unlock()
		if sess == nil {
			http.NotFound(w, r)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", 500)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		sess.conn = conn
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: artex-sandbox-session\r\n\r\n")
		_ = rw.Flush()
		go func() {
			defer close(sess.closed)
			defer conn.Close()
			sc := bufio.NewScanner(rw)
			sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
			enc := json.NewEncoder(conn)
			for sc.Scan() {
				line := sc.Bytes()
				if len(line) == 0 {
					continue
				}
				var req map[string]any
				if err := json.Unmarshal(line, &req); err != nil {
					continue
				}
				method, _ := req["method"].(string)
				idv, hasID := req["id"]
				if !hasID || idv == nil {
					continue // notification
				}
				var result any
				switch method {
				case "initialize":
					result = map[string]any{"protocolVersion": "2024-11-05", "capabilities": map[string]any{}, "serverInfo": map[string]any{"name": "fake-browser", "version": "1"}}
				case "tools/list":
					result = map[string]any{"tools": []map[string]any{
						{"name": "navigate", "description": "navigate browser", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"url": map[string]any{"type": "string"}}}},
						{"name": "snapshot", "description": "snapshot", "inputSchema": map[string]any{"type": "object"}},
					}}
				case "tools/call":
					result = map[string]any{"content": []map[string]any{{"type": "text", "text": "fake-browser-called"}}, "isError": false}
				default:
					_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": idv, "error": map[string]any{"code": -32601, "message": "not found"}})
					continue
				}
				_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": idv, "result": result})
			}
			close(sess.done)
		}()
	})
	fr.server = &http.Server{Handler: mux}
	go func() { _ = fr.server.Serve(ln) }()
	t.Cleanup(func() {
		_ = fr.server.Close()
		fr.mu.Lock()
		for _, s := range fr.sessions {
			if s.conn != nil {
				_ = s.conn.Close()
			}
		}
		fr.mu.Unlock()
		_ = os.Remove(socket)
	})
	return fr
}

func TestP11MCPSandboxSessionRoutingGuardsAndRevocation(t *testing.T) {
	f := newP4Fixture(t)
	dir := testTempDir(t)
	grantsDir := filepath.Join(dir, "grants")
	if err := os.MkdirAll(grantsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	base := testTempDir(t)
	f.s.sandboxDir = base
	f.s.sandboxGrantsDir = grantsDir
	f.s.sandboxSocket = filepath.Join(dir, "runner.sock")
	fr := startFakeSessionRunner(t, dir, grantsDir)
	f.s.sandboxClient = sandbox.NewClient(fr.socket)
	ctx := agent.WithRunInfo(f.ctx, agent.RunInfo{TaskID: f.taskID, IntentID: 0, EngagementMode: db.EngagementModeBounty})

	// 1) Kill switch fails closed before any sandbox session.
	_ = f.pg.SetBool(settingEgressKillSwitch, true)
	if _, err := f.s.connectForRun(ctx, &db.MCPServer{Name: "browser", Transport: "stdio", Command: "/usr/local/bin/playwright-mcp"}); err == nil || !strings.Contains(err.Error(), "kill switch") {
		t.Fatalf("kill switch did not block MCP: %v", err)
	}
	_ = f.pg.SetBool(settingEgressKillSwitch, false)

	// 2) Campaign disabled prerequisite fails closed.
	_ = f.s.setCampaignEnabled(false)
	if _, err := f.s.connectForRun(ctx, &db.MCPServer{Name: "browser", Transport: "stdio", Command: "/usr/local/bin/playwright-mcp"}); err == nil || !strings.Contains(err.Error(), "campaign") {
		t.Fatalf("campaign off did not block MCP: %v", err)
	}
	_ = f.s.setCampaignEnabled(true)

	// 3) Valid campaign/scope/RoE: legacy browser row is normalized and routed
	// through a sandbox session with stale proxy args stripped and proxy env
	// injected by the runner wrapper.
	m := &db.MCPServer{
		Name: "browser", Transport: "stdio", Command: "npx",
		Args: json.RawMessage(`["@playwright/mcp","--headless","--proxy-server","http://stale:1"]`),
		Env:  json.RawMessage(`{"NODE_EXTRA_CA_CERTS":"/stale.pem"}`),
	}
	client, err := f.s.connectForRun(ctx, m)
	if err != nil {
		t.Fatalf("connectForRun: %v", err)
	}
	started := <-fr.starts
	if !started.grantOK || len(started.grant.ProxyToken) == 0 || len(started.grant.CAPEM) == 0 {
		t.Fatalf("sandbox grant invalid: %+v", started.grant)
	}
	joinedReq := strings.Join(started.req.Command, "\n") + "\n" + strings.Join(started.req.Env, "\n") + "\n" + started.rawReq
	for _, secret := range []string{started.grant.ProxyToken, started.grant.ToolToken} {
		if secret != "" && strings.Contains(joinedReq, secret) {
			t.Fatalf("secret leaked in sandbox session request")
		}
	}
	cmdJoined := strings.Join(started.req.Command, " ")
	if !strings.Contains(cmdJoined, "/usr/local/bin/playwright-mcp") || !strings.Contains(cmdJoined, "--proxy-server") || !strings.Contains(cmdJoined, "$HTTP_PROXY") {
		t.Fatalf("playwright wrapper/proxy args wrong: %v", started.req.Command)
	}
	if strings.Contains(cmdJoined, "stale:1") || strings.Contains(cmdJoined, "@playwright/mcp") {
		t.Fatalf("legacy/stale browser args not stripped: %v", started.req.Command)
	}
	envJoined := strings.Join(started.req.Env, "\n")
	if !strings.Contains(envJoined, "PLAYWRIGHT_BROWSERS_PATH=/ms-playwright") {
		t.Fatalf("playwright browser path env missing: %v", started.req.Env)
	}
	if strings.Contains(envJoined, "NODE_EXTRA_CA_CERTS") {
		t.Fatalf("stale secret-ish env crossed into sandbox: %v", started.req.Env)
	}
	if started.req.WorkingDir == "" || !strings.HasPrefix(started.req.WorkingDir, f.m.dir+string(os.PathSeparator)) {
		t.Fatalf("session workdir outside task root: %q", started.req.WorkingDir)
	}
	if _, err := os.Stat(filepath.Join(grantsDir, started.req.RunID+".json")); !os.IsNotExist(err) {
		t.Fatal("grant file not consumed/removed")
	}
	// Fake runner session got the policy-scoped token; it must still be valid
	// before Close and revoked after Close.
	preCode := proxyAuthStatus(t, f.s, started.grant.ProxyToken, f.host)
	if preCode != http.StatusForbidden {
		t.Fatalf("active MCP proxy token expected 403 policy (valid auth), got %d", preCode)
	}
	tools, err := client.Tools(ctx)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	var nav actool.CoreTool
	for _, tl := range tools {
		if tl.Name() == "mcp__browser__navigate" {
			nav = tl
		}
	}
	if nav == nil {
		t.Fatalf("MCP tools missing navigate: %v", tools)
	}
	res, err := nav.Call(ctx, json.RawMessage(`{"url":"http://`+f.host+`/"}`), &actool.ToolContext{})
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "fake-browser-called") {
		t.Fatalf("MCP tool call failed: %+v err=%v", res, err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if code := proxyAuthStatus(t, f.s, started.grant.ProxyToken, f.host); code != http.StatusProxyAuthRequired {
		t.Fatalf("MCP proxy token after Close status=%d want 407", code)
	}
}

func TestP11MCPPolicyAndMigrationDefaults(t *testing.T) {
	f := newP4Fixture(t)
	// Migration defaults: builtin agents web_search=true and browser MCP enabled
	// with visibility for main agent/planner/worker/auto/pentest.
	v, ok, err := f.pg.GetSetting("p11_default_capabilities_v1")
	if err != nil || !ok || v != "true" {
		t.Fatalf("missing p11 defaults migration flag: %v %q %v", err, v, ok)
	}
	var wsCount int
	if err := f.pg.QueryRow(`SELECT count(*) FROM agents WHERE builtin=true AND web_search=false`).Scan(&wsCount); err != nil || wsCount != 0 {
		t.Fatalf("builtin agents without web_search: %d err=%v", wsCount, err)
	}
	var bEnabled bool
	var bCmd string
	if err := f.pg.QueryRow(`SELECT enabled, command FROM mcp_servers WHERE name='browser'`).Scan(&bEnabled, &bCmd); err != nil || !bEnabled || bCmd != "/usr/local/bin/playwright-mcp" {
		t.Fatalf("browser MCP migration wrong: enabled=%v cmd=%q err=%v", bEnabled, bCmd, err)
	}
	var visCount int
	if err := f.pg.QueryRow(`SELECT count(*) FROM agent_visibility v JOIN mcp_servers m ON m.id=v.resource_id JOIN agents a ON a.id=v.agent_id WHERE m.name='browser' AND v.resource_kind='mcp' AND v.enabled AND a.key IN ('mainagent','worker','auto','pentest')`).Scan(&visCount); err != nil || visCount < 4 {
		t.Fatalf("browser MCP visibility rows=%d err=%v", visCount, err)
	}
	// Global web_search defaults ON and runtime opts point at the controlled proxy.
	on, _, _, _, _ := f.m.WebSearch()
	if !on {
		t.Fatal("web_search should default on in P11")
	}
	if o := f.s.webSearchFor("worker"); !o.Enabled || !strings.HasPrefix(o.Proxy, "http://artex-search:") {
		t.Fatalf("worker web_search opts not routed through controlled proxy: enabled=%v proxy=%q", o.Enabled, o.Proxy)
	}
	// Policy prerequisites for web_search/MCP through checkEgress.
	ctx := agent.WithRunInfo(f.ctx, agent.RunInfo{TaskID: f.taskID, IntentID: 0, EngagementMode: db.EngagementModeBounty})
	raw, _ := json.Marshal(map[string]string{"query": "test"})
	if ok, reason, _ := f.s.checkEgress(ctx, "web_search", raw); !ok {
		t.Fatalf("web_search with campaign/scope blocked: %s", reason)
	}
	if ok, _, _ := f.s.checkEgress(ctx, "mcp__browser__snapshot", json.RawMessage(`{}`)); !ok {
		t.Fatal("MCP tool with policy blocked")
	}
	if ok, _, _ := f.s.checkEgress(ctx, "mcp__browser__navigate", json.RawMessage(`{"url":"https://evil.example/"}`)); ok {
		t.Fatal("MCP out-of-scope URL allowed")
	}
	_ = f.s.setCampaignEnabled(false)
	if ok, _, _ := f.s.checkEgress(ctx, "web_search", raw); ok {
		t.Fatal("web_search allowed with campaign disabled")
	}
	_ = f.s.setCampaignEnabled(true)
	_ = f.pg.SetBool(settingEgressKillSwitch, true)
	if ok, _, _ := f.s.checkEgress(ctx, "mcp__browser__snapshot", json.RawMessage(`{}`)); ok {
		t.Fatal("MCP tool allowed with kill switch")
	}
	_ = f.pg.SetBool(settingEgressKillSwitch, false)
}

func TestP11MCPUnconfinedPathsFailClosed(t *testing.T) {
	// No task context -> no unconfined fallback.
	if cl, err := (&Server{}).connectForRun(context.Background(), &db.MCPServer{Name: "browser", Transport: "stdio", Command: "/bin/true"}); err == nil || cl != nil {
		t.Fatalf("connectForRun without task context must fail closed: client=%v err=%v", cl, err)
	}
	// Direct package connector rejects valid configs (only validation errors stay localized).
	if cl, err := connectMCP(context.Background(), &db.MCPServer{Name: "browser", Transport: "stdio", Command: "/bin/true"}); err == nil || cl != nil {
		t.Fatalf("connectMCP unconfined must fail closed: client=%v err=%v", cl, err)
	}
	if cl, err := connectMCP(context.Background(), &db.MCPServer{Name: "remote", Transport: "http", URL: "http://127.0.0.1:1/mcp"}); err == nil || cl != nil {
		t.Fatalf("connectMCP http unconfined must fail closed: client=%v err=%v", cl, err)
	}
	f := newP4Fixture(t)
	if err := f.s.discoverAndCacheMCP(context.Background(), &db.MCPServer{ID: 1, Name: "browser", Transport: "stdio", Command: "/bin/true"}); err == nil {
		t.Fatal("unconfined discoverAndCacheMCP must fail closed")
	}
	// Startup hook is a no-op and must return promptly without spawning MCP.
	f.s.discoverEmptyMCPsOnStartup()
	// Task without engagement policy/scope -> fail closed even with sandbox configured.
	dir := testTempDir(t)
	f.s.sandboxDir = dir
	f.s.sandboxGrantsDir = filepath.Join(dir, "grants")
	f.s.sandboxSocket = filepath.Join(dir, "runner.sock")
	f.s.sandboxClient = sandbox.NewClient(f.s.sandboxSocket)
	ctx := agent.WithRunInfo(f.ctx, agent.RunInfo{TaskID: f.taskID, EngagementMode: db.EngagementModeBounty})
	_ = f.pg.SetBool(settingEgressKillSwitch, true)
	if _, err := f.s.connectForRun(ctx, &db.MCPServer{Name: "browser", Transport: "stdio", Command: "/bin/true"}); err == nil {
		t.Fatal("MCP connected with kill switch active")
	}
	_ = f.pg.SetBool(settingEgressKillSwitch, false)
}
