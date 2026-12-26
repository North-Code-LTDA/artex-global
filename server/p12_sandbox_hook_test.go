package server

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

type p12ExecCapture struct {
	req     sandbox.ExecRequest
	grant   sandbox.Grant
	rawBody string
}

func TestP12SandboxHookVaultSecretsRedactionAndTaskLoopbackPorts(t *testing.T) {
	f := newP4Fixture(t)
	status, created := p12CreateVaultSecret(t, f, map[string]any{
		"scope_kind": "task", "scope_id": f.taskID, "name": "hook-pass", "value": "SandboxHook-Secret-42",
	})
	if status != http.StatusCreated {
		t.Fatalf("create vault secret status=%d resp=%v", status, created)
	}
	// Another task with an active session must never expose its local port to
	// this task's sandbox run.
	other, err := f.pg.CreateTaskWithOptions("p12 other task", "goal", db.TaskCreateOptions{EngagementMode: db.EngagementModePentest})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(strconv.FormatInt(other.ID, 10), DeleteTaskOptions{}) })
	exp := time.Now().Add(time.Hour)
	if _, err := f.pg.CreateNetworkSession(&db.NetworkSession{
		TaskID: f.taskID, Kind: "port_forward", Tool: "pivot", LocalPort: 23456,
		RunID: "run-own", Status: "active", ExpiresAt: exp,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.CreateNetworkSession(&db.NetworkSession{
		TaskID: other.ID, Kind: "port_forward", Tool: "pivot", LocalPort: 23457,
		RunID: "run-other", Status: "active", ExpiresAt: exp,
	}); err != nil {
		t.Fatal(err)
	}

	dir := testTempDir(t)
	grants := filepath.Join(dir, "grants")
	if err := os.MkdirAll(grants, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "runner.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		t.Fatal(err)
	}
	capt := make(chan p12ExecCapture, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/exec", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var cap p12ExecCapture
		cap.rawBody = string(raw)
		_ = json.Unmarshal(raw, &cap.req)
		gp := filepath.Join(grants, cap.req.RunID+".json")
		b, _ := os.ReadFile(gp)
		_ = os.Remove(gp)
		_ = json.Unmarshal(b, &cap.grant)
		// Simulate a sandboxed child that prints the injected secret; the
		// runner/server must redact it before returning to the agent.
		out := "runner-output pw=" + cap.grant.Secrets["PASSWORD"]
		body, _ := json.Marshal(sandbox.ExecResult{Output: out, ExitCode: 0})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
		capt <- cap
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	f.s.sandboxDir = dir
	f.s.sandboxGrantsDir = grants
	f.s.sandboxSocket = socket
	f.s.sandboxClient = sandbox.NewClient(socket)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: f.taskID, EngagementMode: db.EngagementModeBounty})
	res, err := f.s.sandboxExecHook(ctx, agent.SandboxExecRequest{
		Tool: "Bash", Command: "env", WorkingDir: "/app/data/tasks/1", Timeout: 5 * time.Second,
		SecretRefs: map[string]string{"password": "vault://hook-pass"},
	})
	if err != nil {
		t.Fatalf("sandbox hook: %v", err)
	}
	if strings.Contains(res.Output, "SandboxHook-Secret-42") || !strings.Contains(res.Output, "[REDACTED]") {
		t.Fatalf("sandbox hook output not redacted: %q", res.Output)
	}
	cap := <-capt
	if cap.grant.Secrets["PASSWORD"] != "SandboxHook-Secret-42" {
		t.Fatalf("grant secrets=%v", cap.grant.Secrets)
	}
	if strings.Contains(cap.rawBody, "SandboxHook-Secret-42") {
		t.Fatalf("plaintext secret leaked into sandbox RPC body: %s", cap.rawBody)
	}
	if len(cap.req.LoopbackPorts) != 1 || cap.req.LoopbackPorts[0] != 23456 {
		t.Fatalf("loopback ports=%v want only own task port 23456", cap.req.LoopbackPorts)
	}
	entries, _ := os.ReadDir(grants)
	if len(entries) != 0 {
		t.Fatalf("grant not removed: %v", entries)
	}
	audit, err := f.pg.ListVaultAudit(0, f.taskID, 20)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range audit {
		if e.Action == "inject" && e.Result == "ok" && strings.Contains(e.Detail, "sandbox-bash") {
			found = true
		}
		if strings.Contains(e.Detail, "SandboxHook-Secret-42") {
			t.Fatal("vault audit leaked plaintext")
		}
	}
	if !found {
		t.Fatalf("missing sandbox inject audit: %+v", audit)
	}
}

func TestP12SandboxHookRejectsRevokedVaultSecretBeforeRunner(t *testing.T) {
	f := newP4Fixture(t)
	status, created := p12CreateVaultSecret(t, f, map[string]any{
		"scope_kind": "task", "scope_id": f.taskID, "name": "hook-revoked", "value": "Revoked-Hook-Secret",
	})
	if status != http.StatusCreated {
		t.Fatalf("create status=%d", status)
	}
	id := int64(created["id"].(float64))
	if _, err := f.pg.Exec(`UPDATE vault_secrets SET revoked_at=now() WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	// Point the client at an unreachable socket: the hook must fail while
	// resolving the secret and never reach the runner.
	f.s.sandboxDir = testTempDir(t)
	f.s.sandboxGrantsDir = testTempDir(t)
	f.s.sandboxSocket = filepath.Join(f.s.sandboxDir, "runner.sock")
	f.s.sandboxClient = sandbox.NewClient(f.s.sandboxSocket)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: f.taskID, EngagementMode: db.EngagementModeBounty})
	if _, err := f.s.sandboxExecHook(ctx, agent.SandboxExecRequest{
		Tool: "Bash", Command: "env", WorkingDir: "/app/data/tasks/1", Timeout: 5 * time.Second,
		SecretRefs: map[string]string{"password": "vault://hook-revoked"},
	}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "revoked") {
		t.Fatalf("revoked secret hook err=%v", err)
	}
	entries, _ := os.ReadDir(f.s.sandboxGrantsDir)
	if len(entries) != 0 {
		t.Fatalf("grant written despite revoked secret: %v", entries)
	}
}
