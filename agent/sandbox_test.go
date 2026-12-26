package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func toolNames(ts []actool.CoreTool) []string {
	out := make([]string, 0, len(ts))
	for _, t := range ts {
		out = append(out, t.Name())
	}
	return out
}

func TestRequiresSandboxBountyOnly(t *testing.T) {
	if !RequiresSandbox(db.EngagementModeBounty) {
		t.Fatal("bounty must require sandbox")
	}
	for _, m := range []string{"", "pentest", "redteam", "unknown"} {
		if RequiresSandbox(m) {
			t.Fatalf("mode %q must not require sandbox", m)
		}
	}
}

func TestPrepareBaseToolsBountyReplacesBashWebFetchAndDropsShellTools(t *testing.T) {
	base := append(actool.DefaultTools(), actool.ShellSessionTools()...)
	out := prepareBaseToolsForMode(db.EngagementModeBounty, base)
	names := toolNames(out)
	var bash, fetch actool.CoreTool
	for _, tl := range out {
		switch tl.Name() {
		case "Bash":
			bash = tl
		case "WebFetch":
			fetch = tl
		case "shell_open", "shell_send", "shell_read", "shell_close", "shell_list":
			t.Fatalf("bounty base exposed local shell tool %s", tl.Name())
		}
	}
	if bash == nil || fetch == nil {
		t.Fatalf("missing sandboxed tools: %v", names)
	}
	if _, ok := bash.(*sandboxBashTool); !ok {
		t.Fatalf("Bash is not sandboxed: %T", bash)
	}
	if _, ok := fetch.(*sandboxWebFetchTool); !ok {
		t.Fatalf("WebFetch is not sandboxed: %T", fetch)
	}
	schema := bash.InputSchema()
	props, _ := schema["properties"].(map[string]any)
	if _, hasBG := props["run_in_background"]; hasBG {
		t.Fatal("sandbox Bash schema must not advertise run_in_background")
	}
	// Non-bounty keeps the legacy SDK tools.
	legacy := prepareBaseToolsForMode(db.EngagementModePentest, base)
	foundBash := false
	for _, tl := range legacy {
		if tl.Name() == "Bash" {
			if _, ok := tl.(*sandboxBashTool); ok {
				t.Fatal("pentest mode must not replace SDK Bash")
			}
			foundBash = true
		}
	}
	if !foundBash {
		t.Fatal("legacy Bash missing")
	}
}

func TestSandboxBashToolForwardsSafeEnvAndFailsClosed(t *testing.T) {
	oldExec := SandboxExec
	t.Cleanup(func() { SandboxExec = oldExec })
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 7, IntentID: 3, EngagementMode: db.EngagementModeBounty})
	tool := newSandboxBashTool(nil)
	tc := &actool.ToolContext{
		WorkingDir: "/app/data/tasks/7/i3",
		Env: []string{
			"ARTEX_ENGAGEMENT_MODE=bounty",
			"ARTEX_TOOL_TIMEOUT=30",
			"ARTEX_TOOL_TOKEN=super-secret-wrapper",
			"HTTP_PROXY=http://evil:1",
			"SSL_CERT_FILE=/etc/evil",
			"TOOL_ID=42",
		},
	}
	var got SandboxExecRequest
	SandboxExec = func(_ context.Context, req SandboxExecRequest) (SandboxExecResult, error) {
		got = req
		return SandboxExecResult{Output: "hello\n", ExitCode: 0}, nil
	}
	res, err := tool.Call(ctx, json.RawMessage(`{"command":"echo hello","timeout_ms":5000}`), tc)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "hello") {
		t.Fatalf("sandbox Bash call failed: res=%+v err=%v", res, err)
	}
	if got.Command != "echo hello" || got.WorkingDir != tc.WorkingDir || got.Timeout != 5*time.Second {
		t.Fatalf("request mismatch: %+v", got)
	}
	for _, kv := range got.Env {
		if strings.Contains(kv, "TOKEN") || strings.Contains(kv, "PROXY") || strings.Contains(kv, "SSL_CERT") {
			t.Fatalf("secret/proxy env leaked to sandbox request: %q", kv)
		}
	}
	joined := strings.Join(got.Env, ";")
	if !strings.Contains(joined, "ARTEX_ENGAGEMENT_MODE=bounty") || !strings.Contains(joined, "TOOL_ID=42") {
		t.Fatalf("safe env missing: %v", got.Env)
	}
	// Background execution is rejected (no local TaskManager path).
	if res, _ := tool.Call(ctx, json.RawMessage(`{"command":"sleep 1","run_in_background":true}`), tc); !res.IsError {
		t.Fatal("run_in_background must be rejected in sandbox")
	}
	// Nil hook fails closed without executing anything.
	SandboxExec = nil
	if res, _ := tool.Call(ctx, json.RawMessage(`{"command":"id"}`), tc); !res.IsError || !strings.Contains(strings.ToLower(res.Flatten()), "fail-closed") {
		t.Fatalf("nil hook must fail closed: %+v", res.Flatten())
	}
	// Non-bounty context refuses (defense in depth).
	pentest := WithRunInfo(context.Background(), RunInfo{TaskID: 7, EngagementMode: db.EngagementModePentest})
	SandboxExec = func(context.Context, SandboxExecRequest) (SandboxExecResult, error) {
		t.Fatal("hook called for non-bounty context")
		return SandboxExecResult{}, nil
	}
	if res, _ := tool.Call(pentest, json.RawMessage(`{"command":"id"}`), tc); !res.IsError {
		t.Fatal("sandbox Bash accepted non-bounty context")
	}
	// Nonzero exit / timeout shape.
	SandboxExec = func(context.Context, SandboxExecRequest) (SandboxExecResult, error) {
		return SandboxExecResult{Output: "partial", ExitCode: 2}, nil
	}
	if res, _ := tool.Call(ctx, json.RawMessage(`{"command":"false"}`), tc); !res.IsError || !strings.Contains(res.Flatten(), "exit code 2") {
		t.Fatalf("nonzero exit shape wrong: %+v", res.Flatten())
	}
	SandboxExec = func(context.Context, SandboxExecRequest) (SandboxExecResult, error) {
		return SandboxExecResult{Output: "slow", TimedOut: true}, nil
	}
	if res, _ := tool.Call(ctx, json.RawMessage(`{"command":"sleep 99"}`), tc); !res.IsError || !strings.Contains(res.Flatten(), "timed out") {
		t.Fatalf("timeout shape wrong: %+v", res.Flatten())
	}
}

func TestSandboxWebFetchToolForwardsAndFailsClosed(t *testing.T) {
	oldFetch := SandboxFetch
	t.Cleanup(func() { SandboxFetch = oldFetch })
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 7, EngagementMode: db.EngagementModeBounty})
	tool := newSandboxWebFetchTool()
	var got SandboxFetchRequest
	SandboxFetch = func(_ context.Context, req SandboxFetchRequest) (string, error) {
		got = req
		return "HTTP 200 body", nil
	}
	res, err := tool.Call(ctx, json.RawMessage(`{"url":"https://target.test/page","extract":true}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "HTTP 200 body") {
		t.Fatalf("sandbox WebFetch failed: %+v %v", res, err)
	}
	if got.URL != "https://target.test/page" || !got.Extract {
		t.Fatalf("fetch request mismatch: %+v", got)
	}
	for _, raw := range []string{`{"url":"https://x.test/app.js"}`, `{"url":"ftp://x.test/"}`} {
		if res, _ := tool.Call(ctx, json.RawMessage(raw), nil); !res.IsError {
			t.Fatalf("expected rejection for %s", raw)
		}
	}
	SandboxFetch = nil
	if res, _ := tool.Call(ctx, json.RawMessage(`{"url":"https://x.test/"}`), nil); !res.IsError || !strings.Contains(res.Flatten(), "unavailable") {
		t.Fatalf("nil fetch hook must fail closed: %v", res.Flatten())
	}
	if res, _ := tool.Call(WithRunInfo(context.Background(), RunInfo{EngagementMode: db.EngagementModePentest}), json.RawMessage(`{"url":"https://x.test/"}`), nil); !res.IsError {
		t.Fatal("sandbox WebFetch accepted non-bounty context")
	}
}

func TestPlannerBashEnvInSandboxIsNil(t *testing.T) {
	if env := plannerBashEnv(true, "http://task:secret@127.0.0.1:1", "/ca.pem"); env != nil {
		t.Fatalf("sandboxed BashEnv must be nil, got %v", env)
	}
	if env := plannerBashEnv(false, "http://127.0.0.1:1", "/ca.pem"); len(env) == 0 {
		t.Fatal("legacy BashEnv must still carry proxy vars")
	}
}
