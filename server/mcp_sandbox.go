package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/mcp"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// P11: browser/Playwright/MCP execution routed through the rootless sandbox
// (stdio) or the pinned per-task egress proxy (http/sse). No MCP server is
// spawned/talked to outside confinement when a task context is present.

// normalizeMCPCommand upgrades the legacy browser row (npx @playwright/mcp) to
// the globally pinned binary installed in the image so it works offline inside
// the sandbox rootfs (no npm registry access).
func normalizeMCPCommand(m *db.MCPServer) (string, []string) {
	if m == nil {
		return "", nil
	}
	command := strings.TrimSpace(m.Command)
	args := jsonStrSlice(m.Args)
	if command == "npx" && len(args) > 0 && strings.TrimSpace(args[0]) == "@playwright/mcp" {
		command = "/usr/local/bin/playwright-mcp"
		args = args[1:]
	}
	return command, args
}

func (s *Server) requireMCPPolicy(ctx context.Context, ri agent.RunInfo) (string, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return "", errors.New("mcp: database unavailable (fail-closed)")
	}
	if s.m.pg.GetBool(settingEgressKillSwitch, false) {
		return "", errors.New("mcp: egress kill switch is active")
	}
	mode := ri.EngagementMode
	if mode == "" {
		pt, err := s.m.pg.GetTask(ri.TaskID)
		if err != nil || pt == nil {
			return "", errors.New("mcp: unable to determine task engagement mode (fail-closed)")
		}
		mode = pt.EngagementMode
	}
	if mode == db.EngagementModeBounty && !s.campaignEnabled() {
		return mode, errors.New("mcp: campaign is disabled; browser/MCP require an active campaign, scope and RoE")
	}
	if !s.capabilityFeatureEnabled(CapFeatureMCPTools, mode) {
		return mode, errors.New("mcp: mcp_tools capability is disabled for this mode/engagement")
	}
	data, err := s.m.pg.LoadTaskEgressPolicy(ri.TaskID)
	if err != nil {
		return mode, fmt.Errorf("mcp: load engagement policy/scope: %w", err)
	}
	if data == nil {
		return mode, errors.New("mcp: no engagement policy/scope available (fail-closed)")
	}
	return mode, nil
}

func (s *Server) mcpSessionTTL(mode string) time.Duration {
	sec := s.capabilityLimitValue(CapLimitSandboxMaxTimeout, mode)
	if sec <= 0 {
		sec = 1800
	}
	// Keep the MCP stdio/http session bounded like a sandbox run; configurable
	// via the mode's sandbox_max_timeout_sec profile.
	return time.Duration(sec) * time.Second
}

// mcpProxyClient builds an HTTP client bound to the pinned per-task egress
// proxy with a short-lived token. The returned revoke closes idle connections
// and revokes the token; callers must keep the client until the MCP session
// closes.
func (s *Server) mcpProxyClient(taskID int64, ttl time.Duration, insecure bool) (*http.Client, func(), error) {
	if s == nil || s.egressProxy == nil {
		return nil, nil, errors.New("mcp: egress proxy unavailable (fail-closed)")
	}
	if taskID <= 0 {
		return nil, nil, errors.New("mcp: task id required")
	}
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	token, err := s.egressProxy.IssueToken(taskID, ttl)
	if err != nil {
		return nil, nil, fmt.Errorf("mcp: issue egress credential: %w", err)
	}
	pu, err := url.Parse("http://" + s.egressProxy.Addr())
	if err != nil {
		s.egressProxy.RevokeToken(token)
		return nil, nil, err
	}
	pu.User = url.UserPassword("task", token)
	caPEM, err := os.ReadFile(s.egressProxy.CAFile())
	if err != nil || len(caPEM) == 0 {
		s.egressProxy.RevokeToken(token)
		return nil, nil, errors.New("mcp: egress proxy CA unavailable")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		s.egressProxy.RevokeToken(token)
		return nil, nil, errors.New("mcp: invalid egress proxy CA")
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyURL(pu),
		TLSClientConfig:       &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, InsecureSkipVerify: insecure}, //nolint:gosec // explicit operator per-MCP insecure flag
		ForceAttemptHTTP2:     false,
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 45 * time.Second,
		ProxyConnectHeader:    http.Header{},
	}
	client := &http.Client{Transport: tr, Timeout: 0}
	revoke := func() {
		tr.CloseIdleConnections()
		s.egressProxy.RevokeToken(token)
	}
	return client, revoke, nil
}

type revokingMCPClient struct {
	inner  mcpClient
	revoke func()
	once   sync.Once
}

func (c *revokingMCPClient) Tools(ctx context.Context) ([]actool.CoreTool, error) {
	return c.inner.Tools(ctx)
}
func (c *revokingMCPClient) Close() error {
	var err error
	c.once.Do(func() {
		if c.inner != nil {
			err = c.inner.Close()
		}
		if c.revoke != nil {
			c.revoke()
		}
	})
	return err
}

// connectForRun is the task-context-aware MCP connector. It confines stdio
// servers in rootless sandbox sessions and routes HTTP/SSE servers through the
// pinned per-task egress proxy when the run has a task context.
func (s *Server) connectForRun(ctx context.Context, m *db.MCPServer) (mcpClient, error) {
	if m == nil {
		return nil, errors.New("mcp: nil server")
	}
	ri := agent.RunInfoFrom(ctx)
	hasTask := ri.TaskID > 0 && s != nil && s.m != nil && s.m.pg != nil
	if !hasTask {
		return connectMCP(ctx, m)
	}
	mode, err := s.requireMCPPolicy(ctx, ri)
	if err != nil {
		if agent.RequiresSandbox(ri.EngagementMode) {
			return nil, err
		}
		// Non-bounty without scope keeps fail-closed for network MCP transports,
		// but local stdio servers with no target traffic still run sandboxed when
		// possible; otherwise surface the policy error.
		if m.Transport != "stdio" {
			return nil, err
		}
	}
	ttl := s.mcpSessionTTL(mode)
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	command, args := normalizeMCPCommand(m)
	switch m.Transport {
	case "http", "sse":
		if err != nil {
			return nil, err
		}
		if s.egressProxy == nil {
			return nil, errors.New("mcp: egress proxy unavailable (fail-closed)")
		}
		client, revoke, cerr := s.mcpProxyClient(ri.TaskID, ttl+300*time.Second, m.Insecure)
		if cerr != nil {
			return nil, cerr
		}
		headers := jsonStrMap(m.Env)
		var inner mcpClient
		if m.Transport == "http" {
			if strings.TrimSpace(m.URL) == "" {
				revoke()
				return nil, errors.New("mcp: http server URL missing")
			}
			c, nerr := mcphttp.NewWithHTTPClient(ctx, m.Name, m.URL, headers, client)
			if nerr != nil {
				revoke()
				return nil, nerr
			}
			inner = c
		} else {
			if strings.TrimSpace(m.URL) == "" {
				revoke()
				return nil, errors.New("mcp: sse server URL missing")
			}
			c, nerr := mcphttp.NewSSEWithHTTPClient(ctx, m.Name, m.URL, headers, client)
			if nerr != nil {
				revoke()
				return nil, nerr
			}
			inner = c
		}
		return &revokingMCPClient{inner: inner, revoke: revoke}, nil
	case "stdio":
		// In non-bounty tasks with a policy error (no scope configured), a local
		// stdio server that only exposes local tools could still be useful, but
		// P11 routes it through the sandbox anyway; sandbox grant requires policy
		// only for the proxy token? We still require policy for consistency.
		if err != nil {
			return nil, err
		}
		if s.sandboxClient != nil && s.sandboxSocket != "" && s.sandboxDir != "" && s.sandboxGrantsDir != "" && s.egressProxy != nil {
			return s.startSandboxMCP(ctx, ri, m, command, args, ttl)
		}
		if agent.RequiresSandbox(ri.EngagementMode) {
			return nil, errors.New("mcp: sandbox sidecar is not configured (fail-closed)")
		}
		if command == "" {
			return nil, errors.New("mcp: stdio server command missing")
		}
		return mcp.NewStdioClient(ctx, m.Name, command, jsonStrMap(m.Env), args...)
	default:
		return nil, fmt.Errorf("mcp: unsupported transport %q", m.Transport)
	}
}

func (s *Server) startSandboxMCP(ctx context.Context, ri agent.RunInfo, m *db.MCPServer, command string, args []string, ttl time.Duration) (mcpClient, error) {
	if command == "" {
		return nil, errors.New("mcp: stdio server command missing")
	}
	runID, err := randomRunID()
	if err != nil {
		return nil, err
	}
	proxyToken, err := s.egressProxy.IssueToken(ri.TaskID, ttl+300*time.Second)
	if err != nil {
		return nil, errors.New("mcp: failed to issue egress credential")
	}
	revoke := func() { s.egressProxy.RevokeToken(proxyToken) }
	cleanupOnErr := true
	var grantPath string
	defer func() {
		if cleanupOnErr {
			if grantPath != "" {
				_ = os.Remove(grantPath)
			}
			revoke()
		}
	}()
	caPEM, err := os.ReadFile(s.egressProxy.CAFile())
	if err != nil || len(caPEM) == 0 {
		return nil, errors.New("mcp: egress proxy CA unavailable")
	}
	grant := sandbox.Grant{
		RunID:      runID,
		TaskID:     ri.TaskID,
		IntentID:   ri.IntentID,
		ProxyToken: proxyToken,
		CAPEM:      string(caPEM),
		ExpiresAt:  time.Now().Add(ttl + 300*time.Second).Unix(),
	}
	grantPath = filepath.Join(s.sandboxGrantsDir, runID+".json")
	if err := writeSandboxGrant(grantPath, grant); err != nil {
		return nil, errors.New("mcp: failed to write sandbox grant")
	}
	workDir := filepath.Join(s.m.dir, "tasks", strconv.FormatInt(ri.TaskID, 10))
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return nil, errors.New("mcp: task workspace unavailable")
	}
	argv := append([]string{command}, args...)
	// Playwright/Chromium does not honor HTTP_PROXY env; the sandbox forwarder
	// port is only known inside the runner, so wrap playwright-mcp to pass the
	// runner-injected HTTP_PROXY as --proxy-server (and strip any stale
	// traffic-capture proxy arg that points at the server container).
	if filepath.Base(command) == "playwright-mcp" || command == "/usr/local/bin/playwright-mcp" {
		args = stripProxyArgs(args)
		// Playwright MCP bundles a newer playwright-core revision than the
		// pinned image browser build; point it at the pinned Chromium binary,
		// force all traffic through the runner proxy (no-sandbox is required
		// inside the unprivileged userns where nested Chromium sandbox is
		// unavailable by design).
		script := `CHROME="$(ls -d /ms-playwright/chromium-*/chrome-linux*/chrome 2>/dev/null | head -n 1)"; ` +
			`if [ -n "$CHROME" ]; then exec /usr/local/bin/playwright-mcp "$@" --no-sandbox --proxy-server "$HTTP_PROXY" --executable-path "$CHROME"; ` +
			`else exec /usr/local/bin/playwright-mcp "$@" --no-sandbox --proxy-server "$HTTP_PROXY"; fi`
		argv = append([]string{"/bin/bash", "-c", script, "playwright-mcp"}, args...)
	}
	// Only non-secret runtime hints may cross into the sandbox session; the
	// runner's buildChildEnv enforces the allowlist again. In particular MCP
	// env credentials are never passed (use secret_ref/vault instead).
	env := []string{}
	for k, v := range jsonStrMap(m.Env) {
		if k == "PLAYWRIGHT_BROWSERS_PATH" || k == "PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD" {
			if v != "" {
				env = append(env, k+"="+v)
			}
		}
	}
	if len(env) == 0 {
		env = append(env, "PLAYWRIGHT_BROWSERS_PATH=/ms-playwright")
	}
	timeoutSec := int(ttl / time.Second)
	if timeoutSec <= 0 {
		timeoutSec = 1800
	}
	startCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	started, err := s.sandboxClient.StartSession(startCtx, sandbox.SessionStartRequest{
		RunID:      runID,
		Command:    argv,
		WorkingDir: workDir,
		TimeoutMS:  timeoutSec * 1000,
		Env:        env,
	})
	if err != nil {
		return nil, fmt.Errorf("mcp: sandbox session start failed: %w", err)
	}
	attachCtx, acancel := context.WithTimeout(ctx, 30*time.Second)
	defer acancel()
	conn, err := s.sandboxClient.AttachSession(attachCtx, started.SessionID)
	if err != nil {
		// Cannot cancel the session on this API path; closing grant not enough.
		// The runner timeout bounds any unattached session.
		return nil, fmt.Errorf("mcp: sandbox session attach failed: %w", err)
	}
	sc := newSandboxStdioClient(m.Name, conn)
	initCtx, icancel := context.WithTimeout(ctx, 90*time.Second)
	defer icancel()
	if err := sc.initialize(initCtx); err != nil {
		_ = sc.Close()
		return nil, err
	}
	cleanupOnErr = false
	_ = grantPath // consumed by runner
	sc.onClose = revoke
	return sc, nil
}

// --- JSON-RPC stdio client over a sandbox session stream ---

type sbMCPRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type sbMCPError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *sbMCPError) Error() string { return fmt.Sprintf("mcp rpc error %d: %s", e.Code, e.Message) }

type sbMCPResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *sbMCPError     `json:"error"`
}

type mcpStdioConn struct {
	w       io.Writer
	mu      sync.Mutex
	nextID  int
	pending map[int]chan sbMCPResponse
	closeCh chan struct{}
	once    sync.Once
}

func newMCPStdioConn(r io.Reader, w io.Writer) *mcpStdioConn {
	c := &mcpStdioConn{w: w, pending: map[int]chan sbMCPResponse{}, closeCh: make(chan struct{})}
	go c.readLoop(r)
	return c
}

func (c *mcpStdioConn) readLoop(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var resp sbMCPResponse
		if err := json.Unmarshal(line, &resp); err != nil {
			continue
		}
		if resp.ID == 0 {
			continue
		}
		c.mu.Lock()
		ch := c.pending[resp.ID]
		delete(c.pending, resp.ID)
		c.mu.Unlock()
		if ch != nil {
			ch <- resp
		}
	}
	c.once.Do(func() { close(c.closeCh) })
}

func (c *mcpStdioConn) notify(method string, params any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writeLocked(sbMCPRequest{JSONRPC: "2.0", Method: method, Params: params})
}

func (c *mcpStdioConn) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	ch := make(chan sbMCPResponse, 1)
	c.pending[id] = ch
	err := c.writeLocked(sbMCPRequest{JSONRPC: "2.0", ID: id, Method: method, Params: params})
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.closeCh:
		return nil, fmt.Errorf("mcp: connection closed")
	case resp := <-ch:
		if resp.Error != nil {
			return nil, resp.Error
		}
		return resp.Result, nil
	}
}

func (c *mcpStdioConn) writeLocked(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = c.w.Write(data)
	return err
}

type sandboxStdioClient struct {
	server  string
	conn    *mcpStdioConn
	closer  io.Closer
	onClose func()
	once    sync.Once
}

func newSandboxStdioClient(server string, rw io.ReadWriteCloser) *sandboxStdioClient {
	return &sandboxStdioClient{server: server, conn: newMCPStdioConn(rw, rw), closer: rw}
}

func (c *sandboxStdioClient) initialize(ctx context.Context) error {
	if _, err := c.conn.call(ctx, "initialize", map[string]any{
		"protocolVersion": "2024-11-05",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "artex", "version": "0.2"},
	}); err != nil {
		return err
	}
	return c.conn.notify("notifications/initialized", map[string]any{})
}

type sandboxRemoteTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func (c *sandboxStdioClient) Tools(ctx context.Context) ([]actool.CoreTool, error) {
	raw, err := c.conn.call(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var res struct {
		Tools []sandboxRemoteTool `json:"tools"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, err
	}
	out := make([]actool.CoreTool, 0, len(res.Tools))
	for _, rt := range res.Tools {
		out = append(out, c.wrap(rt))
	}
	return out, nil
}

func (c *sandboxStdioClient) wrap(rt sandboxRemoteTool) actool.CoreTool {
	schema := rt.InputSchema
	if schema == nil {
		schema = map[string]any{"type": "object"}
	}
	full := mcp.ToolName(c.server, rt.Name)
	return actool.Build(actool.Spec{
		Name:        full,
		Description: rt.Description,
		Schema:      schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.AskUser("call MCP tool " + full + "?")
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var args any
			if len(in) > 0 {
				_ = json.Unmarshal(in, &args)
			}
			raw, err := c.conn.call(ctx, "tools/call", map[string]any{"name": rt.Name, "arguments": args})
			if err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			var res struct {
				Content []struct {
					Type string `json:"type"`
					Text string `json:"text"`
				} `json:"content"`
				IsError bool `json:"isError"`
			}
			if err := json.Unmarshal(raw, &res); err != nil {
				return actool.Errorf("Error: bad MCP response: " + err.Error()), nil
			}
			var text string
			for _, blk := range res.Content {
				text += blk.Text
			}
			return actool.Result{Content: []llm.ContentBlock{llm.TextBlock(actool.Capture(tc, text))}, IsError: res.IsError}, nil
		},
	})
}

func (c *sandboxStdioClient) Close() error {
	var err error
	c.once.Do(func() {
		if c.closer != nil {
			err = c.closer.Close()
		}
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}
