package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/vault"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// SandboxExecRequest is the host-side contract for one isolated sandboxed command.
// It carries no credentials: the server broker issues/revokes them per run.
type SandboxExecRequest struct {
	Tool       string
	Command    string
	WorkingDir string
	Timeout    time.Duration
	Env        []string
	Stdin      []byte
	// SecretRefs maps normalized env suffixes (ARTEX_SECRET_<KEY>) to vault://
	// references resolved server-side for this run only; values never enter the
	// agent transcript and are redacted from returned output.
	SecretRefs map[string]string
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
// tools inside the isolated sidecar. P11 routes every engagement mode
// (bounty/pentest/redteam) through the per-run rootless sandbox so no
// agent-launched process runs unconfined in the platform container.
func RequiresSandbox(string) bool {
	return true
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
	desc := "Executes a shell command inside the per-run rootless sandbox. By default there is no direct network route: HTTP(S) must go through the platform's pinned egress proxy (HTTP(S)_PROXY is injected automatically); direct raw sockets exist only when the operator explicitly enabled the raw_sockets capability for an authorized scope/RoE. Background tasks are disabled; use timeout_ms (bounded by the server sandbox timeout ceiling)."
	if t.base != nil && strings.TrimSpace(t.base.Description()) != "" {
		desc = t.base.Description() + "\n\n[P11 sandbox] Runs in the per-run rootless sandbox (namespaces/rootfs/seccomp; no direct network except explicit raw_sockets scope opt-in; pinned proxy for HTTP(S); run_in_background disabled)."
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
			"timeout_ms": map[string]any{"type": "integer", "description": "Timeout in ms (default 120000, bounded by the server sandbox timeout ceiling)."},
			"secrets": map[string]any{
				"type": "object", "additionalProperties": map[string]any{"type": "string"},
				"description": "Optional vault injection for this command: key -> vault:// reference (max 8). Values are injected only as ARTEX_SECRET_<KEY> env vars in the child process and redacted from output.",
			},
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
		return actool.Errorf("Error: sandboxed Bash is unavailable for this run (fail-closed)"), nil
	}
	var in struct {
		Command         string            `json:"command"`
		TimeoutMS       int               `json:"timeout_ms"`
		RunInBackground bool              `json:"run_in_background"`
		Secrets         map[string]string `json:"secrets"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Errorf("Error: " + err.Error()), nil
	}
	if strings.TrimSpace(in.Command) == "" {
		return actool.Errorf("Error: command is required"), nil
	}
	if in.RunInBackground {
		return actool.Errorf("Error: run_in_background is disabled in the per-run sandbox; pass timeout_ms (bounded by server profile) and run synchronously"), nil
	}
	if SandboxExec == nil {
		return actool.Errorf("Error: bounty sandbox is unavailable (fail-closed); no command was executed"), nil
	}
	timeout := 120 * time.Second
	maxTimeout := SandboxMaxTimeoutForMode(RunInfoFrom(ctx).EngagementMode)
	if in.TimeoutMS > 0 {
		timeout = time.Duration(in.TimeoutMS) * time.Millisecond
		if timeout > maxTimeout {
			timeout = maxTimeout
		}
	}
	if len(in.Secrets) > 8 {
		return actool.Errorf("Error: too many secrets requested (max 8)"), nil
	}
	refs := map[string]string{}
	for rawKey, rawRef := range in.Secrets {
		key, kerr := vault.NormalizeEnvKey(rawKey)
		if kerr != nil {
			return actool.Errorf(fmt.Sprintf("Error: invalid secret key %q: %v", rawKey, kerr)), nil
		}
		ref := strings.TrimSpace(rawRef)
		if ref == "" || len(ref) > 256 || strings.ContainsAny(ref, "\x00\r\n") {
			return actool.Errorf(fmt.Sprintf("Error: invalid vault reference for secret %q", rawKey)), nil
		}
		refs[key] = ref
	}
	req := SandboxExecRequest{
		Tool:    "Bash",
		Command: in.Command,
		Timeout: timeout,
	}
	if len(refs) > 0 {
		req.SecretRefs = refs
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
		return actool.Errorf("Error: sandboxed WebFetch is unavailable for this run (fail-closed)"), nil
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

// confinedFileTool keeps the SDK Read/Write/Edit/LS implementations but
// confines every path operation to the current task/session workspace via
// os.Root (no absolute paths outside it, no symlink escapes).
type confinedFileTool struct {
	actool.CoreTool
}

func newConfinedFileTool(base actool.CoreTool) actool.CoreTool {
	return &confinedFileTool{CoreTool: base}
}

func workspaceRelativePath(rootPath, raw string) (string, error) {
	if strings.ContainsRune(raw, 0) {
		return "", errors.New("invalid path")
	}
	if filepath.IsAbs(raw) {
		rel, err := filepath.Rel(filepath.Clean(rootPath), filepath.Clean(raw))
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return "", errors.New("path is outside the task workspace")
		}
		return rel, nil
	}
	rel := filepath.Clean(raw)
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", errors.New("path is outside the task workspace")
	}
	return rel, nil
}

var (
	sandboxLimitsMu           sync.RWMutex
	maxConfinedFileBytes      = 64 << 20
	confinedFileLimitResolver func(mode string) int64
)

// SetConfinedFileLimit updates the fallback confined workspace file size
// threshold (used when no mode-aware resolver is wired).
func SetConfinedFileLimit(limit int64) {
	sandboxLimitsMu.Lock()
	defer sandboxLimitsMu.Unlock()
	if limit > 0 {
		maxConfinedFileBytes = int(limit)
	}
}

// SetConfinedFileLimitResolver wires a server capability resolver evaluated per
// task engagement mode.
func SetConfinedFileLimitResolver(fn func(mode string) int64) {
	sandboxLimitsMu.Lock()
	defer sandboxLimitsMu.Unlock()
	confinedFileLimitResolver = fn
}

func confinedFileLimitForMode(mode string) int {
	sandboxLimitsMu.RLock()
	fn := confinedFileLimitResolver
	sandboxLimitsMu.RUnlock()
	if fn != nil {
		if v := fn(mode); v > 0 {
			return int(v)
		}
	}
	sandboxLimitsMu.RLock()
	defer sandboxLimitsMu.RUnlock()
	return maxConfinedFileBytes
}

// ConfinedFileLimitForMode reports the effective per-mode confined file limit.
func ConfinedFileLimitForMode(mode string) int { return confinedFileLimitForMode(mode) }

// ConfinedFileLimit reports the effective confined workspace file size limit
// with the resolver's default mode (fallback default when unwired).
func ConfinedFileLimit() int { return confinedFileLimitForMode("") }

var (
	sandboxTimeoutMu         sync.RWMutex
	sandboxMaxRunTimeout     = 30 * time.Minute
	sandboxTimeoutResolverFn func(mode string) time.Duration
)

// SetSandboxMaxTimeout updates the fallback per-command sandbox timeout ceiling.
func SetSandboxMaxTimeout(d time.Duration) {
	sandboxTimeoutMu.Lock()
	defer sandboxTimeoutMu.Unlock()
	if d > 0 {
		sandboxMaxRunTimeout = d
	}
}

// SetSandboxMaxTimeoutResolver wires a server capability resolver evaluated per
// task engagement mode.
func SetSandboxMaxTimeoutResolver(fn func(mode string) time.Duration) {
	sandboxTimeoutMu.Lock()
	defer sandboxTimeoutMu.Unlock()
	sandboxTimeoutResolverFn = fn
}

// SandboxMaxTimeoutForMode reports the effective per-mode sandbox timeout ceiling.
func SandboxMaxTimeoutForMode(mode string) time.Duration {
	sandboxTimeoutMu.RLock()
	fn := sandboxTimeoutResolverFn
	sandboxTimeoutMu.RUnlock()
	if fn != nil {
		if d := fn(mode); d > 0 {
			return d
		}
	}
	sandboxTimeoutMu.RLock()
	defer sandboxTimeoutMu.RUnlock()
	return sandboxMaxRunTimeout
}

// SandboxMaxTimeout reports the effective sandbox per-command timeout ceiling
// with the resolver's default mode.
func SandboxMaxTimeout() time.Duration { return SandboxMaxTimeoutForMode("") }

var errConfinedFileTooLarge = errors.New("file exceeds confined workspace size limit")

// workspaceAnchor derives the trusted, non-renameable task/session root
// (data/tasks/<taskID> or data/sessions/<sessionID>) and the workspace path
// beneath it. Opening the task/session root (not tc.WorkingDir directly) is
// essential: tc.WorkingDir (tasks/<id>/i<n>) is itself writable by the task's
// sandboxed children and could be swapped for a symlink; parent task dirs are
// not writable by sandboxed code.
func workspaceAnchor(workingDir string) (string, string, error) {
	clean := filepath.Clean(workingDir)
	if !filepath.IsAbs(clean) {
		return "", "", errors.New("task workspace is not absolute")
	}
	trimmed := strings.Trim(clean, string(os.PathSeparator))
	if trimmed == "" {
		return "", "", errors.New("task workspace is invalid")
	}
	parts := strings.Split(trimmed, string(os.PathSeparator))
	idx := -1
	for i := len(parts) - 1; i >= 0; i-- {
		if parts[i] == "tasks" || parts[i] == "sessions" {
			idx = i
			break
		}
	}
	if idx < 0 || idx+1 >= len(parts) {
		return "", "", errors.New("task workspace is outside tasks/sessions roots")
	}
	anchor := string(os.PathSeparator) + filepath.Join(parts[:idx+2]...)
	wsRel := "."
	if idx+2 < len(parts) {
		wsRel = filepath.Join(parts[idx+2:]...)
	}
	if wsRel == ".." || strings.HasPrefix(wsRel, ".."+string(os.PathSeparator)) || filepath.IsAbs(wsRel) {
		return "", "", errors.New("invalid task workspace")
	}
	return anchor, wsRel, nil
}

func anchoredWorkspacePath(wsRel, rel string) string {
	if wsRel == "." || wsRel == "" {
		return rel
	}
	if rel == "." || rel == "" {
		return wsRel
	}
	return filepath.Join(wsRel, rel)
}

func readConfinedLimited(root *os.Root, rel string, limit int) ([]byte, error) {
	// O_NONBLOCK + Fstat regular-file check avoids blocking forever if the
	// workspace entry is swapped for a FIFO/device between stat and open.
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if info.Size() > int64(limit) {
		return nil, errConfinedFileTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, errConfinedFileTooLarge
	}
	return data, nil
}

func writeConfinedRegular(root *os.Root, rel string, data []byte, limit int) error {
	if len(data) > limit {
		return errConfinedFileTooLarge
	}
	// O_NONBLOCK + Fstat regular-file check avoids blocking on FIFOs/opening
	// devices; O_TRUNC is done only after the type check.
	f, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	_, err = f.Write(data)
	return err
}

func (t *confinedFileTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if !RequiresSandbox(RunInfoFrom(ctx).EngagementMode) {
		return t.CoreTool.Call(ctx, input, tc)
	}
	if tc == nil || strings.TrimSpace(tc.WorkingDir) == "" {
		return actool.Errorf("Error: task workspace is unavailable"), nil
	}
	rootPath := filepath.Clean(tc.WorkingDir)
	anchor, wsRel, aerr := workspaceAnchor(rootPath)
	if aerr != nil {
		return actool.Errorf("Error: " + aerr.Error()), nil
	}
	// Reject a symlink at the trusted anchor itself. Parent tasks/sessions
	// directories are root-owned and not writable by sandboxed code.
	st, lerr := os.Lstat(anchor)
	if lerr != nil || st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return actool.Errorf("Error: task workspace anchor is not a real directory"), nil
	}
	// The parent tasks/sessions directory must also be a real directory not
	// writable by group/other (so sandboxed code cannot rename the task root).
	parent := filepath.Dir(anchor)
	pst, perr := os.Lstat(parent)
	if perr != nil || pst.Mode()&os.ModeSymlink != 0 || !pst.IsDir() || pst.Mode().Perm()&0o022 != 0 {
		return actool.Errorf("Error: task workspace parent is not a trusted directory"), nil
	}
	root, err := os.OpenRoot(anchor)
	if err != nil {
		return actool.Errorf("Error: task workspace unavailable: " + err.Error()), nil
	}
	defer root.Close()
	limitBytes := confinedFileLimitForMode(RunInfoFrom(ctx).EngagementMode)
	switch t.Name() {
	case "Read":
		var in struct {
			FilePath string `json:"file_path"`
			Offset   int    `json:"offset"`
			Limit    int    `json:"limit"`
		}
		if err := json.Unmarshal(input, &in); err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		if strings.TrimSpace(in.FilePath) == "" {
			return actool.Errorf("Error: file_path is required"), nil
		}
		rel, rerr := workspaceRelativePath(rootPath, in.FilePath)
		if rerr != nil {
			return actool.Errorf("Error: " + rerr.Error()), nil
		}
		rel = anchoredWorkspacePath(wsRel, rel)
		info, serr := root.Stat(rel)
		if serr != nil {
			return actool.Errorf(fmt.Sprintf("Error reading %s: %v", in.FilePath, serr)), nil
		}
		if info.IsDir() {
			return actool.Errorf(fmt.Sprintf("Error: %s is a directory, not a file. Use LS to list its contents.", in.FilePath)), nil
		}
		if !info.Mode().IsRegular() {
			return actool.Errorf(fmt.Sprintf("Error reading %s: not a regular file", in.FilePath)), nil
		}
		data, rerr := readConfinedLimited(root, rel, limitBytes)
		if rerr != nil {
			return actool.Errorf(fmt.Sprintf("Error reading %s: %v", in.FilePath, rerr)), nil
		}
		limitN := 8000
		if len(data) < limitN {
			limitN = len(data)
		}
		for i := 0; i < limitN; i++ {
			if data[i] == 0 {
				return actool.Text(fmt.Sprintf("[binary file %s not shown — %d bytes]", in.FilePath, len(data))), nil
			}
		}
		lines := strings.Split(string(data), "\n")
		start := 0
		if in.Offset > 0 {
			start = in.Offset - 1
		}
		if start > len(lines) {
			start = len(lines)
		}
		limit := in.Limit
		if limit <= 0 {
			limit = 2000
		}
		end := start + limit
		if end > len(lines) {
			end = len(lines)
		}
		var b strings.Builder
		for i := start; i < end; i++ {
			line := lines[i]
			if len(line) > 2000 {
				line = line[:2000] + "… [line truncated]"
			}
			fmt.Fprintf(&b, "%6d\t%s\n", i+1, line)
		}
		if b.Len() == 0 {
			if len(data) == 0 {
				return actool.Text("(file is empty)"), nil
			}
			return actool.Text("(no lines in the requested range)"), nil
		}
		return actool.Text(actool.Capture(tc, b.String())), nil
	case "Write":
		var in struct {
			FilePath string `json:"file_path"`
			Content  string `json:"content"`
		}
		if err := json.Unmarshal(input, &in); err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		if strings.TrimSpace(in.FilePath) == "" {
			return actool.Errorf("Error: file_path is required"), nil
		}
		rel, rerr := workspaceRelativePath(rootPath, in.FilePath)
		if rerr != nil {
			return actool.Errorf("Error: " + rerr.Error()), nil
		}
		if len(in.Content) > limitBytes {
			return actool.Errorf("Error: content exceeds confined workspace size limit"), nil
		}
		rel = anchoredWorkspacePath(wsRel, rel)
		existed := false
		if info, err := root.Stat(rel); err == nil {
			if info.IsDir() {
				return actool.Errorf(fmt.Sprintf("Error: %s is an existing directory, not a file.", in.FilePath)), nil
			}
			if !info.Mode().IsRegular() {
				return actool.Errorf(fmt.Sprintf("Error writing %s: not a regular file", in.FilePath)), nil
			}
			existed = true
		}
		if dir := filepath.Dir(rel); dir != "." && dir != "" {
			if err := root.MkdirAll(dir, 0o700); err != nil {
				return actool.Errorf("Error creating directory: " + err.Error()), nil
			}
		}
		if err := writeConfinedRegular(root, rel, []byte(in.Content), limitBytes); err != nil {
			return actool.Errorf(fmt.Sprintf("Error writing %s: %v", in.FilePath, err)), nil
		}
		verb := "Created"
		if existed {
			verb = "Overwrote"
		}
		return actool.Text(fmt.Sprintf("%s %s (%d bytes)", verb, in.FilePath, len(in.Content))), nil
	case "Edit":
		var in struct {
			FilePath   string `json:"file_path"`
			OldString  string `json:"old_string"`
			NewString  string `json:"new_string"`
			ReplaceAll bool   `json:"replace_all"`
		}
		if err := json.Unmarshal(input, &in); err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		if in.OldString == "" {
			return actool.Errorf("Error: old_string must not be empty"), nil
		}
		if in.OldString == in.NewString {
			return actool.Errorf("Error: old_string and new_string are identical"), nil
		}
		if strings.TrimSpace(in.FilePath) == "" {
			return actool.Errorf("Error: file_path is required"), nil
		}
		rel, rerr := workspaceRelativePath(rootPath, in.FilePath)
		if rerr != nil {
			return actool.Errorf("Error: " + rerr.Error()), nil
		}
		if len(in.NewString) > limitBytes {
			return actool.Errorf("Error: new content exceeds confined workspace size limit"), nil
		}
		rel = anchoredWorkspacePath(wsRel, rel)
		data, err := readConfinedLimited(root, rel, limitBytes)
		if err != nil {
			return actool.Errorf(fmt.Sprintf("Error reading %s: %v", in.FilePath, err)), nil
		}
		content := string(data)
		count := strings.Count(content, in.OldString)
		if count == 0 {
			return actool.Errorf(fmt.Sprintf("Error: old_string not found in %s", in.FilePath)), nil
		}
		if count > 1 && !in.ReplaceAll {
			return actool.Errorf(fmt.Sprintf("Error: old_string is not unique in %s (%d matches); add context or set replace_all", in.FilePath, count)), nil
		}
		replN := int64(1)
		if in.ReplaceAll {
			replN = int64(count)
		}
		newSize := int64(len(content)) - replN*int64(len(in.OldString)) + replN*int64(len(in.NewString))
		if newSize < 0 || newSize > int64(limitBytes) {
			return actool.Errorf("Error: edited content exceeds confined workspace size limit"), nil
		}
		var updated string
		if in.ReplaceAll {
			updated = strings.ReplaceAll(content, in.OldString, in.NewString)
		} else {
			updated = strings.Replace(content, in.OldString, in.NewString, 1)
		}
		if len(updated) > limitBytes {
			return actool.Errorf("Error: edited content exceeds confined workspace size limit"), nil
		}
		if err := writeConfinedRegular(root, rel, []byte(updated), limitBytes); err != nil {
			return actool.Errorf(fmt.Sprintf("Error writing %s: %v", in.FilePath, err)), nil
		}
		return actool.Text(fmt.Sprintf("Edited %s (%d replacement(s))", in.FilePath, count)), nil
	case "LS":
		var in struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(input, &in); err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		raw := in.Path
		if raw == "" {
			raw = "."
		}
		rel, rerr := workspaceRelativePath(rootPath, raw)
		if rerr != nil {
			return actool.Errorf("Error: " + rerr.Error()), nil
		}
		rel = anchoredWorkspacePath(wsRel, rel)
		// O_NONBLOCK avoids hanging on a FIFO if the path is non-directory;
		// f.Stat then verifies it is a directory before ReadDir.
		f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return actool.Errorf(fmt.Sprintf("Error listing %s: %v", in.Path, err)), nil
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.IsDir() {
			return actool.Errorf(fmt.Sprintf("Error listing %s: not a directory", in.Path)), nil
		}
		entries, err := f.ReadDir(-1)
		if err != nil {
			return actool.Errorf(fmt.Sprintf("Error listing %s: %v", in.Path, err)), nil
		}
		if len(entries) == 0 {
			return actool.Text("(empty directory)"), nil
		}
		sort.Slice(entries, func(i, j int) bool {
			if entries[i].IsDir() != entries[j].IsDir() {
				return entries[i].IsDir()
			}
			return entries[i].Name() < entries[j].Name()
		})
		var b strings.Builder
		for _, e := range entries {
			if e.IsDir() {
				fmt.Fprintf(&b, "%s/\n", e.Name())
				continue
			}
			var size int64
			if fi, err := e.Info(); err == nil {
				size = fi.Size()
			}
			fmt.Fprintf(&b, "%s\t%d bytes\n", e.Name(), size)
		}
		return actool.Text(actool.Capture(tc, b.String())), nil
	default:
		return actool.Errorf("Error: unsupported confined file tool"), nil
	}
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
		case "Read", "Write", "Edit", "LS":
			out = append(out, newConfinedFileTool(t))
		case "MultiEdit", "Glob", "Grep":
			// Search/glob/multiedit surface is omitted in bounty; sandboxed Bash
			// (grep/find/sed) covers those operations without root-side reads.
			continue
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
