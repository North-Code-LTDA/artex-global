package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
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

func TestRequiresSandboxAllModes(t *testing.T) {
	for _, m := range []string{"", db.EngagementModeBounty, db.EngagementModePentest, db.EngagementModeRedteam, "unknown"} {
		if !RequiresSandbox(m) {
			t.Fatalf("P11 mode %q must require the rootless sandbox", m)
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
	// P11: every mode uses the sandboxed tools; shell PTY tools are dropped.
	pentestPrepared := prepareBaseToolsForMode(db.EngagementModePentest, base)
	var pBash, pFetch actool.CoreTool
	for _, tl := range pentestPrepared {
		switch tl.Name() {
		case "Bash":
			pBash = tl
		case "WebFetch":
			pFetch = tl
		case "shell_open", "shell_send", "shell_read", "shell_close", "shell_list":
			t.Fatalf("pentest base exposed unconfined shell tool %s", tl.Name())
		}
	}
	if _, ok := pBash.(*sandboxBashTool); !ok {
		t.Fatalf("pentest Bash is not sandboxed: %T", pBash)
	}
	if _, ok := pFetch.(*sandboxWebFetchTool); !ok {
		t.Fatalf("pentest WebFetch is not sandboxed: %T", pFetch)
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
	// P11: pentest/redteam contexts are sandboxed through the same hook.
	pentest := WithRunInfo(context.Background(), RunInfo{TaskID: 7, EngagementMode: db.EngagementModePentest})
	var sawPentest bool
	SandboxExec = func(_ context.Context, req SandboxExecRequest) (SandboxExecResult, error) {
		sawPentest = true
		return SandboxExecResult{Output: "pentest-sandbox-ok", ExitCode: 0}, nil
	}
	if res, _ := tool.Call(pentest, json.RawMessage(`{"command":"id"}`), tc); res.IsError || !strings.Contains(res.Flatten(), "pentest-sandbox-ok") || !sawPentest {
		t.Fatalf("pentest sandbox Bash failed: %+v saw=%v", res.Flatten(), sawPentest)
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

func findTool(tools []actool.CoreTool, name string) actool.CoreTool {
	for _, t := range tools {
		if t.Name() == name {
			return t
		}
	}
	return nil
}

func TestBountyFileToolsAreConfinedToTaskWorkspace(t *testing.T) {
	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	taskRoot := filepath.Join(dataDir, "tasks", "7")
	root := filepath.Join(taskRoot, "i1")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "inside.txt"), []byte("hello world\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(dataDir, "outside-secret.txt")
	if err := os.WriteFile(outside, []byte("OUTSIDE-WORKDIR-SECRET"), 0o644); err != nil {
		t.Fatal(err)
	}
	otherTask := filepath.Join(dataDir, "tasks", "8", "i1")
	if err := os.MkdirAll(otherTask, 0o700); err != nil {
		t.Fatal(err)
	}
	otherSecret := filepath.Join(otherTask, "secret.txt")
	if err := os.WriteFile(otherSecret, []byte("OTHER-TASK-SECRET"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "leak")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(otherSecret, filepath.Join(root, "leak-task")); err != nil {
		t.Fatal(err)
	}
	// Sparse oversized file in workspace must not be loaded into memory.
	large := filepath.Join(root, "large.bin")
	if err := os.WriteFile(large, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(large, int64(maxConfinedFileBytes)+1); err != nil {
		t.Fatal(err)
	}
	tools := prepareBaseToolsForMode(db.EngagementModeBounty, actool.DefaultTools())
	for _, dropped := range []string{"MultiEdit", "Glob", "Grep"} {
		if findTool(tools, dropped) != nil {
			t.Fatalf("%s must be omitted in bounty", dropped)
		}
	}
	for _, name := range []string{"Read", "Write", "Edit", "LS"} {
		tl := findTool(tools, name)
		if tl == nil {
			t.Fatalf("missing confined tool %s", name)
		}
		if _, ok := tl.(*confinedFileTool); !ok {
			t.Fatalf("%s is not confined in bounty: %T", name, tl)
		}
	}
	read := findTool(tools, "Read")
	write := findTool(tools, "Write")
	edit := findTool(tools, "Edit")
	ls := findTool(tools, "LS")
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 7, EngagementMode: db.EngagementModeBounty})
	tc := &actool.ToolContext{WorkingDir: root}

	// Inside relative + absolute path work.
	if res, _ := read.Call(ctx, json.RawMessage(`{"file_path":"inside.txt"}`), tc); res.IsError || !strings.Contains(res.Flatten(), "hello world") {
		t.Fatalf("relative read failed: %v", res.Flatten())
	}
	if res, _ := read.Call(ctx, json.RawMessage(fmt.Sprintf(`{"file_path":%q}`, filepath.Join(root, "inside.txt"))), tc); res.IsError || !strings.Contains(res.Flatten(), "hello world") {
		t.Fatalf("absolute inside read failed: %v", res.Flatten())
	}
	// Outside absolute, traversal, symlink escape (other task/outside) and server secrets are denied.
	for _, raw := range []string{outside, otherSecret, "../outside-secret.txt", "a/../../outside-secret.txt", "leak", "leak-task", "/proc/self/environ", "/etc/passwd"} {
		in, _ := json.Marshal(map[string]any{"file_path": raw})
		if res, _ := read.Call(ctx, in, tc); !res.IsError {
			t.Fatalf("Read escaped workspace with %q: %s", raw, res.Flatten())
		}
	}
	if res, _ := ls.Call(ctx, json.RawMessage(`{"path":"."}`), tc); res.IsError || !strings.Contains(res.Flatten(), "inside.txt") {
		t.Fatalf("LS inside failed: %v", res.Flatten())
	}
	if res, _ := ls.Call(ctx, json.RawMessage(fmt.Sprintf(`{"path":%q}`, dataDir)), tc); !res.IsError {
		t.Fatalf("LS outside workspace succeeded: %s", res.Flatten())
	}
	in, _ := json.Marshal(map[string]any{"file_path": "../evil.txt", "content": "x"})
	if res, _ := write.Call(ctx, in, tc); !res.IsError {
		t.Fatalf("Write outside workspace succeeded: %s", res.Flatten())
	}
	if _, err := os.Stat(filepath.Join(dataDir, "evil.txt")); !os.IsNotExist(err) {
		t.Fatal("outside file was created")
	}
	if res, _ := write.Call(ctx, json.RawMessage(`{"file_path":"sub/new.txt","content":"abc"}`), tc); res.IsError {
		t.Fatalf("Write inside failed: %v", res.Flatten())
	}
	if res, _ := edit.Call(ctx, json.RawMessage(`{"file_path":"sub/new.txt","old_string":"abc","new_string":"xyz"}`), tc); res.IsError {
		t.Fatalf("Edit inside failed: %v", res.Flatten())
	}
	if b, _ := os.ReadFile(filepath.Join(root, "sub", "new.txt")); string(b) != "xyz" {
		t.Fatalf("edited content = %q", b)
	}
	in, _ = json.Marshal(map[string]any{"file_path": "../evil2.txt", "old_string": "x", "new_string": "y"})
	if res, _ := edit.Call(ctx, in, tc); !res.IsError {
		t.Fatalf("Edit outside succeeded: %s", res.Flatten())
	}
	// Outside target of a symlink also cannot be read/edited through the link.
	in, _ = json.Marshal(map[string]any{"file_path": "leak", "old_string": "OUTSIDE", "new_string": "HACKED"})
	if res, _ := edit.Call(ctx, in, tc); !res.IsError {
		t.Fatalf("Edit through escaping symlink succeeded: %s", res.Flatten())
	}
	if b, _ := os.ReadFile(outside); string(b) != "OUTSIDE-WORKDIR-SECRET" {
		t.Fatalf("outside secret modified: %q", b)
	}
	// Oversized sparse file must be rejected without loading it.
	if res, _ := read.Call(ctx, json.RawMessage(`{"file_path":"large.bin"}`), tc); !res.IsError || !strings.Contains(strings.ToLower(res.Flatten()), "size limit") {
		t.Fatalf("oversized Read not rejected: %s", res.Flatten())
	}
	if res, _ := edit.Call(ctx, json.RawMessage(`{"file_path":"large.bin","old_string":"x","new_string":"y"}`), tc); !res.IsError {
		t.Fatalf("oversized Edit not rejected: %s", res.Flatten())
	}
	// FIFO/non-regular workspace entries must fail fast (never block ARTEX).
	pipe := filepath.Join(root, "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	checkFastError := func(name string, tl actool.CoreTool, input string) {
		t.Helper()
		ch := make(chan actool.Result, 1)
		go func() {
			res, _ := tl.Call(ctx, json.RawMessage(input), tc)
			ch <- res
		}()
		select {
		case res := <-ch:
			if !res.IsError {
				t.Fatalf("%s on FIFO succeeded: %s", name, res.Flatten())
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s hung on FIFO", name)
		}
	}
	checkFastError("Read FIFO", read, `{"file_path":"pipe"}`)
	checkFastError("Write FIFO", write, `{"file_path":"pipe","content":"x"}`)
	checkFastError("Edit FIFO", edit, `{"file_path":"pipe","old_string":"a","new_string":"b"}`)
	checkFastError("LS FIFO", ls, `{"path":"pipe"}`)

	// Edit expansion must be bounded before allocation (replace_all and empty old).
	many := strings.Repeat("a", maxConfinedFileBytes)
	manyPath := filepath.Join(root, "many.txt")
	if err := os.WriteFile(manyPath, []byte(many), 0o600); err != nil {
		t.Fatal(err)
	}
	bigRepl := strings.Repeat("bb", 1024)
	inExpand, _ := json.Marshal(map[string]any{
		"file_path": "many.txt", "old_string": "a", "new_string": bigRepl, "replace_all": true,
	})
	if res, _ := edit.Call(ctx, inExpand, tc); !res.IsError || !strings.Contains(strings.ToLower(res.Flatten()), "size limit") {
		t.Fatalf("Edit expansion not rejected by size limit: %s", res.Flatten())
	}
	inEmptyOld, _ := json.Marshal(map[string]any{
		"file_path": "many.txt", "old_string": "", "new_string": "x", "replace_all": true,
	})
	if res, _ := edit.Call(ctx, inEmptyOld, tc); !res.IsError {
		t.Fatalf("Edit with empty old_string succeeded: %s", res.Flatten())
	}
	if fi, _ := os.Stat(manyPath); fi == nil || fi.Size() != int64(maxConfinedFileBytes) {
		t.Fatalf("many.txt changed after rejected edits: %v", fi)
	}
	// Oversized Write content is rejected as well.
	inBigWrite, _ := json.Marshal(map[string]any{
		"file_path": "too-big.txt", "content": strings.Repeat("z", maxConfinedFileBytes+1),
	})
	if res, _ := write.Call(ctx, inBigWrite, tc); !res.IsError || !strings.Contains(strings.ToLower(res.Flatten()), "size limit") {
		t.Fatalf("oversized Write not rejected: %s", res.Flatten())
	}

	// CRITICAL: the WorkingDir itself (tasks/7/i1) is writable by sandboxed code;
	// swapping it for a symlink to / or another task must NOT let os.Root escape.
	rootReal := root + ".real"
	if err := os.Rename(root, rootReal); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/", root); err != nil {
		t.Fatal(err)
	}
	if res, _ := read.Call(ctx, json.RawMessage(`{"file_path":"etc/passwd"}`), tc); !res.IsError {
		t.Fatalf("Read escaped through WorkingDir symlink to /: %s", res.Flatten())
	}
	if res, _ := ls.Call(ctx, json.RawMessage(`{"path":"."}`), tc); !res.IsError {
		t.Fatalf("LS escaped through WorkingDir symlink to /: %s", res.Flatten())
	}
	_ = os.Remove(root)
	if err := os.Symlink("../../8/i1", root); err != nil {
		t.Fatal(err)
	}
	if res, _ := read.Call(ctx, json.RawMessage(`{"file_path":"secret.txt"}`), tc); !res.IsError {
		t.Fatalf("Read escaped through WorkingDir relative symlink to other task: %s", res.Flatten())
	}
	_ = os.Remove(root)
	if err := os.Rename(rootReal, root); err != nil {
		t.Fatal(err)
	}
}
