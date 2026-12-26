package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// SandboxExecRequest is the host-side contract for one isolated bounty command.
// It carries no credentials: the server broker issues/revokes them per run.
type SandboxExecRequest struct {
	Tool       string
	Command    string
	WorkingDir string
	Timeout    time.Duration
	Env        []string
	Stdin      []byte
}

// SandboxExecResult is the bounded outcome of a sandboxed command.
type SandboxExecResult struct {
	Output   string
	ExitCode int
	TimedOut bool
	Canceled bool
	Error    string
}

// SandboxFetchRequest is the host-side contract for a proxied GET.
type SandboxFetchRequest struct {
	URL     string
	Extract bool
}

// SandboxExec is wired by the server to the sidecar client + credential broker.
// A nil hook fails closed (never falls back to local command execution).
var SandboxExec func(ctx context.Context, req SandboxExecRequest) (SandboxExecResult, error)

// SandboxFetch is wired by the server to the pinned-proxy fetch path without a
// direct retry fallback.
var SandboxFetch func(ctx context.Context, req SandboxFetchRequest) (string, error)

// RequiresSandbox reports whether a task engagement mode must execute agent
// tools inside the isolated sidecar. Bounty tasks are hard-gated by P4.1/P1.3.
func RequiresSandbox(mode string) bool {
	return ResolvePromptMode(mode) == db.EngagementModeBounty
}

func sandboxSafeEnv(env []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" || seen[k] || strings.ContainsAny(k+v, "\x00\n\r") {
			continue
		}
		up := strings.ToUpper(k)
		if strings.Contains(up, "TOKEN") || strings.Contains(up, "PROXY") || strings.Contains(up, "SECRET") ||
			strings.Contains(up, "PASSWORD") || strings.Contains(up, "API_KEY") || strings.Contains(up, "CERT") ||
			strings.Contains(up, "CA_") {
			continue
		}
		if k == "ARTEX_ENGAGEMENT_MODE" || k == "ARTEX_TOOL_TIMEOUT" || strings.HasPrefix(k, "TOOL_") {
			seen[k] = true
			out = append(out, k+"="+v)
		}
	}
	return out
}

type sandboxBashTool struct {
	base actool.CoreTool
}

func newSandboxBashTool(base actool.CoreTool) actool.CoreTool {
	return &sandboxBashTool{base: base}
}

func (t *sandboxBashTool) Name() string { return "Bash" }

func (t *sandboxBashTool) Description() string {
	desc := "Executes a shell command inside the isolated bounty sandbox. There is no direct network route: HTTP(S) must go through the platform's pinned egress proxy (HTTP(S)_PROXY is injected automatically). Background tasks are disabled; use timeout_ms (max 600000)."
	if t.base != nil && strings.TrimSpace(t.base.Description()) != "" {
		desc = t.base.Description() + "\n\n[P4.1 sandbox] Runs in the isolated bounty sidecar (no direct network; pinned proxy only; run_in_background disabled)."
	}
	return desc
}

func (t *sandboxBashTool) Prompt() string {
	if t.base != nil && strings.TrimSpace(t.base.Prompt()) != "" {
		return t.base.Prompt()
	}
	return "Runs a shell command (bash -c) in the isolated sandbox working directory. Use for local processing and for commands that reach authorized targets only through the injected proxy."
}

func (t *sandboxBashTool) InputSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"command":    map[string]any{"type": "string", "description": "The shell command to execute."},
			"timeout_ms": map[string]any{"type": "integer", "description": "Timeout in ms (default 120000, max 600000)."},
		},
		"required": []any{"command"},
	}
}

func (t *sandboxBashTool) IsReadOnly(in json.RawMessage) bool {
	if t.base != nil {
		return t.base.IsReadOnly(in)
	}
	return false
}

func (t *sandboxBashTool) IsConcurrencySafe(in json.RawMessage) bool { return false }

func (t *sandboxBashTool) CheckPermissions(ctx context.Context, in json.RawMessage, pc permission.Context) permission.Decision {
	if t.base != nil {
		return t.base.CheckPermissions(ctx, in, pc)
	}
	return permission.AskUser("run sandboxed shell command")
}

func (t *sandboxBashTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if !RequiresSandbox(RunInfoFrom(ctx).EngagementMode) {
		return actool.Errorf("Error: sandboxed Bash is only available for bounty tasks"), nil
	}
	var in struct {
		Command         string `json:"command"`
		TimeoutMS       int    `json:"timeout_ms"`
		RunInBackground bool   `json:"run_in_background"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Errorf("Error: " + err.Error()), nil
	}
	if strings.TrimSpace(in.Command) == "" {
		return actool.Errorf("Error: command is required"), nil
	}
	if in.RunInBackground {
		return actool.Errorf("Error: run_in_background is disabled in the isolated bounty sandbox; pass timeout_ms (max 600000) and run synchronously"), nil
	}
	if SandboxExec == nil {
		return actool.Errorf("Error: bounty sandbox is unavailable (fail-closed); no command was executed"), nil
	}
	timeout := 120 * time.Second
	if in.TimeoutMS > 0 {
		timeout = time.Duration(in.TimeoutMS) * time.Millisecond
		if timeout > 600*time.Second {
			timeout = 600 * time.Second
		}
	}
	req := SandboxExecRequest{
		Tool:    "Bash",
		Command: in.Command,
		Timeout: timeout,
	}
	if tc != nil {
		req.WorkingDir = tc.WorkingDir
		req.Env = sandboxSafeEnv(tc.Env)
	}
	res, err := SandboxExec(ctx, req)
	if err != nil {
		return actool.Errorf("Error: sandbox execution failed (fail-closed): " + sanitizeSandboxErr(err)), nil
	}
	out := res.Output
	if res.TimedOut {
		if strings.TrimSpace(out) == "" {
			out = "(no output)"
		}
		out += fmt.Sprintf("\n\n[command timed out after %s]", timeout)
		return actool.Errorf(captureSandboxOutput(tc, out)), nil
	}
	if res.Canceled {
		if strings.TrimSpace(out) == "" {
			out = "(no output)"
		}
		out += "\n\n[command canceled]"
		return actool.Errorf(captureSandboxOutput(tc, out)), nil
	}
	if res.Error != "" && res.ExitCode == -1 {
		if strings.TrimSpace(out) == "" {
			out = "(no output)"
		}
		out += "\n\n[failed to run: " + sanitizeSandboxErr(errors.New(res.Error)) + "]"
		return actool.Errorf(captureSandboxOutput(tc, out)), nil
	}
	if res.ExitCode != 0 {
		if strings.TrimSpace(out) == "" {
			out = "(no output)"
		}
		out += fmt.Sprintf("\n\n[exit code %d]", res.ExitCode)
		return actool.Errorf(captureSandboxOutput(tc, out)), nil
	}
	if strings.TrimSpace(out) == "" {
		out = "(command produced no output)"
	}
	return actool.Text(captureSandboxOutput(tc, out)), nil
}

func captureSandboxOutput(tc *actool.ToolContext, out string) string {
	if tc == nil {
		return out
	}
	return actool.Capture(tc, out)
}

func sanitizeSandboxErr(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	// The broker/runner never returns credentials, but bound and strip control
	// characters defensively before handing text to the model/transcript.
	if len(s) > 500 {
		s = s[:500]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\n' && r != '\t' {
			return ' '
		}
		return r
	}, s)
}

type sandboxWebFetchTool struct{}

func newSandboxWebFetchTool() actool.CoreTool { return &sandboxWebFetchTool{} }

func (t *sandboxWebFetchTool) Name() string { return "WebFetch" }

func (t *sandboxWebFetchTool) Description() string {
	return "Fetches an HTTP(S) URL strictly through the campaign's pinned egress proxy (scope, exclusions, redirects and rate limits enforced; no direct network fallback). Returns the page/API response text; static assets are refused."
}

func (t *sandboxWebFetchTool) Prompt() string {
	return "Use only for authorized in-scope URLs. Set extract=true to append basic recon listings (comments, script/form/meta hints) when fetching HTML."
}

func (t *sandboxWebFetchTool) InputSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"url":     map[string]any{"type": "string", "description": "The absolute http(s) URL to fetch."},
			"extract": map[string]any{"type": "boolean", "description": "When true, append a basic recon section derived from the HTML."},
		},
		"required": []any{"url"},
	}
}

func (t *sandboxWebFetchTool) IsReadOnly(json.RawMessage) bool        { return true }
func (t *sandboxWebFetchTool) IsConcurrencySafe(json.RawMessage) bool { return true }
func (t *sandboxWebFetchTool) CheckPermissions(ctx context.Context, _ json.RawMessage, _ permission.Context) permission.Decision {
	if RequiresSandbox(RunInfoFrom(ctx).EngagementMode) {
		return permission.Allowed()
	}
	return permission.AskUser("fetch external URL via pinned proxy")
}

func (t *sandboxWebFetchTool) Call(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
	if !RequiresSandbox(RunInfoFrom(ctx).EngagementMode) {
		return actool.Errorf("Error: sandboxed WebFetch is only available for bounty tasks"), nil
	}
	var in struct {
		URL     string `json:"url"`
		Extract bool   `json:"extract"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Errorf("Error: " + err.Error()), nil
	}
	if !strings.HasPrefix(in.URL, "http://") && !strings.HasPrefix(in.URL, "https://") {
		return actool.Errorf("Error: url must start with http:// or https://"), nil
	}
	if isStaticAssetURL(in.URL) {
		return actool.Errorf("Error: WebFetch does not fetch static assets; fetch the owning page instead."), nil
	}
	if SandboxFetch == nil {
		return actool.Errorf("Error: bounty WebFetch is unavailable (fail-closed)"), nil
	}
	out, err := SandboxFetch(ctx, SandboxFetchRequest{URL: in.URL, Extract: in.Extract})
	if err != nil {
		return actool.Errorf("Error fetching URL: " + sanitizeSandboxErr(err)), nil
	}
	return actool.Text(out), nil
}

var sandboxStaticAssetExts = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true, ".css": true, ".map": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true,
	".webp": true, ".avif": true, ".ico": true, ".bmp": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".wasm": true, ".mp4": true, ".webm": true, ".mp3": true, ".wav": true, ".ogg": true,
}

func isStaticAssetURL(raw string) bool {
	path := raw
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	// Ignore scheme://host
	if i := strings.Index(path, "://"); i >= 0 {
		rest := path[i+3:]
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			path = rest[slash:]
		} else {
			path = "/"
		}
	}
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		path = path[i+1:]
	}
	dot := strings.LastIndexByte(path, '.')
	if dot < 0 {
		return false
	}
	return sandboxStaticAssetExts[strings.ToLower(path[dot:])]
}

// prepareBaseToolsForMode replaces local execution/network tools with their
// sandboxed equivalents for bounty tasks and drops interactive PTY shell tools.
// Call this BEFORE AugmentTools so tool aliases (bash/web_fetch) wrap the
// sandboxed handlers rather than the local SDK ones.
func prepareBaseToolsForMode(mode string, base []actool.CoreTool) []actool.CoreTool {
	if !RequiresSandbox(mode) {
		return base
	}
	out := make([]actool.CoreTool, 0, len(base)+1)
	haveWebFetch := false
	for _, t := range base {
		if t == nil {
			continue
		}
		switch t.Name() {
		case "Bash":
			out = append(out, newSandboxBashTool(t))
		case "WebFetch":
			haveWebFetch = true
			out = append(out, newSandboxWebFetchTool())
		case "shell_open", "shell_send", "shell_read", "shell_close", "shell_list":
			continue
		default:
			out = append(out, t)
		}
	}
	if !haveWebFetch {
		out = append(out, newSandboxWebFetchTool())
	}
	return out
}

// plannerBashEnv keeps legacy proxy env for non-sandboxed modes; bounty runs
// receive their proxy env from the sandbox runner instead (never a token).
func plannerBashEnv(sandboxed bool, proxyAddr, caCert string) []string {
	if sandboxed {
		return nil
	}
	return proxyEnv(proxyAddr, caCert)
}
