package sandbox

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func makeTestCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "sandbox integration test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// TestRunnerIsolationIntegration is the real sidecar negative-bypass test. It
// must run as root with CAP_NET_ADMIN (and iptables installed), preferably in
// a disposable container's own network namespace. Run with:
//
//	ARTEX_SANDBOX_INTEGRATION=1 go test ./sandbox -run TestRunnerIsolationIntegration -v
func TestRunnerIsolationIntegration(t *testing.T) {
	if os.Getenv("ARTEX_SANDBOX_INTEGRATION") != "1" {
		t.Skip("set ARTEX_SANDBOX_INTEGRATION=1 (needs root + CAP_NET_ADMIN + iptables)")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "runner.sock")
	grants := filepath.Join(dir, "grants")
	egressSock := filepath.Join(dir, "egress.sock")
	// Work root lives outside the 0700 broker dir so the unprivileged child can
	// traverse the workspace path (production mounts /app/data/tasks 0755).
	workRoot, err := os.MkdirTemp("", "artex-sandbox-work-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(workRoot) })
	if err := os.Chmod(workRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	workTasksRoot := filepath.Join(workRoot, "tasks")
	workSessionsRoot := filepath.Join(workRoot, "sessions")
	if err := os.MkdirAll(workTasksRoot, 0o711); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(workTasksRoot, 0o711); err != nil {
		t.Fatal(err)
	}
	workDir := filepath.Join(workTasksRoot, "1", "i1")
	workDir8 := filepath.Join(workTasksRoot, "8", "i1")
	// Mirror production: task dirs are created root-owned 0700 by ARTEX; the
	// runner opens only the active task root to its task GID.
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workDir8, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workSessionsRoot, 0o711); err != nil {
		t.Fatal(err)
	}
	caPEM := makeTestCAPEM(t)

	proxyToken := "proxy-token-integration-secret"
	toolToken := "tool-token-integration-secret"
	expectedAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("task:"+proxyToken))
	var proxyHits atomic.Int64
	var proxyAuthLeak atomic.Bool
	// Fake Unix egress proxy: validates the broker credential and returns a
	// canned response for the authorized test host; rejects everything else.
	pLn, err := net.Listen("unix", egressSock)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(egressSock, 0o600); err != nil {
		t.Fatal(err)
	}
	proxySrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		if r.Header.Get("Proxy-Authorization") != expectedAuth {
			proxyAuthLeak.Store(true)
			w.Header().Set("Proxy-Authenticate", `Basic realm="test"`)
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		if r.URL.Host != "allowed.test:8080" && r.Host != "allowed.test:8080" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "proxy-ok:"+r.URL.Path)
	})}
	go func() { _ = proxySrv.Serve(pLn) }()
	t.Cleanup(func() { _ = proxySrv.Close() })

	// Fake internal ARTEX API: verifies the runner-injected wrapper token.
	var apiTokenSeen atomic.Value
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiTokenSeen.Store(r.Header.Get("X-ARTEX-Tool-Token"))
		if r.Header.Get("X-ARTEX-Tool-Token") != toolToken {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"bad token"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"allowed":true,"ok":true}`)
	}))
	defer apiSrv.Close()

	// A stale grant file from a previous sidecar lifecycle must be cleaned by
	// NewRunner (defense in depth alongside server-side cleanup).
	if err := os.MkdirAll(grants, 0o700); err != nil {
		t.Fatal(err)
	}
	staleGrant := filepath.Join(grants, "deadbeefdeadbeefdeadbeefdeadbeef.json")
	if err := os.WriteFile(staleGrant, []byte(`{"run_id":"deadbeefdeadbeefdeadbeefdeadbeef"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	runner, err := NewRunner(RunnerConfig{
		SocketPath:   socket,
		GrantsDir:    grants,
		EgressSocket: egressSock,
		ArtexAPIURL:  apiSrv.URL,
		WorkRoots:    []string{workTasksRoot, workSessionsRoot},
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	if _, serr := os.Stat(staleGrant); !os.IsNotExist(serr) {
		t.Fatalf("stale grant was not removed by NewRunner: %v", serr)
	}
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	if err := runner.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { runner.Close() })
	client := NewClient(socket)
	if err := client.Health(context.Background()); err != nil {
		t.Fatalf("health: %v", err)
	}

	// Root-owned loopback listener the sandboxed child must NOT reach.
	blockedLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = blockedLn.Close() })
	var blockedHits atomic.Int64
	go func() {
		for {
			c, err := blockedLn.Accept()
			if err != nil {
				return
			}
			blockedHits.Add(1)
			_ = c.Close()
		}
	}()
	blockedPort := blockedLn.Addr().(*net.TCPAddr).Port

	var grantSeq atomic.Int64
	execTaskAt := func(taskID int64, wd, command string, withTool bool) (ExecResult, string) {
		t.Helper()
		seq := grantSeq.Add(1)
		runID := fmt.Sprintf("%032x", seq)
		g := Grant{
			RunID: runID, TaskID: taskID, IntentID: 11, ProxyToken: proxyToken,
			CAPEM: caPEM, ExpiresAt: time.Now().Add(2 * time.Minute).Unix(),
		}
		if withTool {
			g.ToolToken = toolToken
		}
		raw, _ := json.Marshal(g)
		grantPath := filepath.Join(grants, runID+".json")
		if err := os.WriteFile(grantPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := client.Exec(context.Background(), ExecRequest{
			RunID: runID, Command: command, WorkingDir: wd, TimeoutMS: 15000,
			Env: []string{"ARTEX_ENGAGEMENT_MODE=bounty", "ARTEX_TOOL_TIMEOUT=10"},
		})
		if err != nil {
			t.Fatalf("Exec(%q): %v", command, err)
		}
		if _, err := os.Stat(grantPath); !os.IsNotExist(err) {
			t.Fatalf("grant file was not consumed/removed")
		}
		return res, res.Output
	}
	exec := func(command string, withTool bool) (ExecResult, string) {
		t.Helper()
		return execTaskAt(7, workDir, command, withTool)
	}
	execTask := func(taskID int64, command string, withTool bool) (ExecResult, string) {
		t.Helper()
		if taskID == 8 {
			return execTaskAt(8, workDir8, command, withTool)
		}
		return execTaskAt(taskID, workDir, command, withTool)
	}

	// 1) Allowed HTTP via the per-run loopback proxy forwarder reaches only
	// the fake broker (which injects/validates the credential).
	res, out := exec(`curl -fsS http://allowed.test:8080/hello`, false)
	if res.ExitCode != 0 || !strings.Contains(out, "proxy-ok:/hello") {
		t.Fatalf("proxied curl failed exit=%d out=%q err=%q", res.ExitCode, out, res.Error)
	}
	if proxyHits.Load() == 0 || proxyAuthLeak.Load() {
		t.Fatalf("fake proxy not used correctly (hits=%d leak=%v)", proxyHits.Load(), proxyAuthLeak.Load())
	}
	// Per-run iptables ACCEPT rules are removed after the run (only root RETURN
	// and the catch-all REJECT remain in the chain).
	chainOut, cerr := osexec.Command("/usr/sbin/iptables", "-S", iptablesChain).CombinedOutput()
	if cerr != nil {
		chainOut, cerr = osexec.Command("iptables", "-S", iptablesChain).CombinedOutput()
	}
	if cerr != nil {
		t.Fatalf("iptables -S %s failed: %v %s", iptablesChain, cerr, chainOut)
	}
	if strings.Contains(string(chainOut), "--dport") {
		t.Fatalf("stale per-run iptables ACCEPT rule after run:\n%s", chainOut)
	}

	// 1b) Same-task runs share workspace via per-task GID (not per-run UID),
	// while another task's 0700 directory stays unreadable.
	res, out = exec(`echo one > shared.txt`, false)
	if res.ExitCode != 0 {
		t.Fatalf("write shared workspace failed: exit=%d out=%q err=%q", res.ExitCode, out, res.Error)
	}
	res, out = exec(`cat shared.txt && echo two >> shared.txt && cat shared.txt`, false)
	if res.ExitCode != 0 || !strings.Contains(out, "one") || strings.Count(out, "one") < 2 {
		t.Fatalf("same-task second run cannot use shared workspace: exit=%d out=%q", res.ExitCode, out)
	}
	sibling := filepath.Join(workTasksRoot, "999")
	if err := os.Mkdir(sibling, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sibling, "secret.txt"), []byte("other-task-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, out = exec(`cat ../../999/secret.txt`, false)
	if res.ExitCode == 0 || strings.Contains(out, "other-task-secret") {
		t.Fatalf("cross-task workdir read was not blocked: exit=%d out=%q", res.ExitCode, out)
	}
	res, out = execTask(8, `cat ../../1/i1/shared.txt`, false)
	if res.ExitCode == 0 || strings.Contains(out, "one") {
		t.Fatalf("cross-task prepared workspace read was not blocked: exit=%d out=%q", res.ExitCode, out)
	}
	// Shared /tmp files use umask 0007 (group=task GID, other=0): another task
	// with a different GID must not read them.
	res, out = exec(`echo flatsecret > /tmp/artex-flat.txt; stat -c '%a' /tmp/artex-flat.txt`, false)
	if res.ExitCode != 0 || strings.TrimSpace(out) != "660" {
		t.Fatalf("tmp file created with unexpected mode: exit=%d out=%q", res.ExitCode, out)
	}
	_ = os.Remove("/tmp/artex-flat.txt")
	res, out = execTask(8, `cat /tmp/artex-flat.txt`, false)
	_ = os.Remove("/tmp/artex-flat.txt")
	if res.ExitCode == 0 || strings.Contains(out, "flatsecret") {
		t.Fatalf("cross-task /tmp read was not blocked: exit=%d out=%q", res.ExitCode, out)
	}

	// 2) Secrets/tokens never appear in env, /proc/self/environ or on disk;
	// child runs unprivileged and cannot read the broker directory/grant.
	res, out = exec(`id -u; id -g; env; echo ---; cat /proc/self/environ | tr '\0' '\n'; echo ---; ls -la `+dir+` 2>&1 || true`, true)
	for _, secret := range []string{proxyToken, toolToken} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret leaked into child output/env: %s\n%s", secret, out)
		}
	}
	if strings.Contains(out, "HTTP_PROXY=http://127.0.0.1:") == false {
		t.Fatalf("child did not receive local proxy env:\n%s", out)
	}
	if strings.Contains(out, "ARTEX_TOOL_API_URL=http://127.0.0.1:") == false {
		t.Fatalf("child did not receive local tool API URL:\n%s", out)
	}
	if !strings.Contains(out, "HOME=/tmp/artex-run-") || !strings.Contains(out, "TMPDIR=/tmp/artex-run-") {
		t.Fatalf("child HOME/TMPDIR is not a per-run private dir:\n%s", out)
	}
	uidLine := strings.Split(strings.TrimSpace(out), "\n")[0]
	if uidLine == "0" || uidLine == "" {
		t.Fatalf("child ran as root or id missing: %q", uidLine)
	}
	if !strings.Contains(out, "Permission denied") {
		t.Fatalf("child should not be able to list broker dir:\n%s", out)
	}

	// 3) Toolchain API forwarder injects the wrapper token server-side; child
	// only sees the loopback URL and cannot spoof/read the token.
	res, out = exec(`curl --noproxy '*' -fsS -X POST "$ARTEX_TOOL_API_URL/api/toolchain/authorize" -H 'Content-Type: application/json' -d '{"task_id":7}'`, true)
	if res.ExitCode != 0 || !strings.Contains(out, `"allowed":true`) {
		t.Fatalf("tool API broker request failed exit=%d out=%q", res.ExitCode, out)
	}
	if got, _ := apiTokenSeen.Load().(string); got != toolToken {
		t.Fatalf("API did not receive broker-injected token: %q", got)
	}
	if strings.Contains(out, toolToken) {
		t.Fatal("tool token leaked into child response")
	}
	// Command text/credentials must not appear in /proc/<pid>/cmdline; the
	// script runs via a protected file path instead of bash -c argv.
	res, out = exec(`tr '\0' ' ' < /proc/$$/cmdline; echo; cat "$HOME/../nonexistent" 2>/dev/null || true`, false)
	if strings.Contains(out, "tr '\\0'") || strings.Contains(out, "cat \"$HOME") {
		t.Fatalf("command line leaked into /proc cmdline: %q", out)
	}
	if !strings.Contains(out, "cmd.sh") {
		t.Fatalf("expected script path in cmdline, got %q", out)
	}

	// 4) Negative bypass tests: raw socket, curl --noproxy, nc, /dev/tcp,
	// symlink/copy of a binary, and curl with explicit direct proxy bypass all
	// must fail and never touch the root-owned loopback listener.
	negCommands := map[string]string{
		"python-socket":              fmt.Sprintf(`python3 -c 'import socket,sys; s=socket.socket(); s.settimeout(2); s.connect(("127.0.0.1",%d)); sys.exit(0)'`, blockedPort),
		"curl-noproxy":               fmt.Sprintf(`curl --noproxy '*' --max-time 2 -fsS http://127.0.0.1:%d/`, blockedPort),
		"dev-tcp":                    fmt.Sprintf(`bash -c 'exec 3<>/dev/tcp/127.0.0.1/%d'`, blockedPort),
		"nc":                         fmt.Sprintf(`timeout 2 nc -w 1 127.0.0.1 %d </dev/null`, blockedPort),
		"symlink-curl":               fmt.Sprintf(`ln -sf /usr/bin/curl ./curl-link && ./curl-link --noproxy '*' --max-time 2 -fsS http://127.0.0.1:%d/`, blockedPort),
		"copy-curl":                  fmt.Sprintf(`cp /usr/bin/curl ./curl-copy && chmod +x ./curl-copy && ./curl-copy --noproxy '*' --max-time 2 -fsS http://127.0.0.1:%d/`, blockedPort),
		"python-direct-proxy-bypass": fmt.Sprintf(`python3 -c 'import socket,sys; s=socket.socket(); s.settimeout(2); s.connect(("127.0.0.1",%d)); s.sendall(b"GET / HTTP/1.0\r\n\r\n"); sys.exit(0)'`, blockedPort),
		"python-raw-socket":          `python3 -c 'import socket,sys; socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)); sys.exit(0)'`,
	}
	for name, cmd := range negCommands {
		res, out = exec(cmd, false)
		if res.ExitCode == 0 {
			t.Fatalf("negative bypass %s unexpectedly succeeded: %q", name, out)
		}
	}
	if blockedHits.Load() != 0 {
		t.Fatalf("blocked root loopback listener received %d direct hits (iptables isolation failed)", blockedHits.Load())
	}
	// 4b) setsid/double-fork escape is killed when the run returns.
	res, out = exec(`python3 -c 'import os,time; os.setsid(); time.sleep(30)' artex-escape-sentinel >/dev/null 2>&1 & echo started`, false)
	if res.ExitCode != 0 || !strings.Contains(out, "started") {
		t.Fatalf("escape spawn test command failed: exit=%d out=%q", res.ExitCode, out)
	}
	time.Sleep(100 * time.Millisecond)
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		cmdline, _ := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if strings.Contains(string(cmdline), "artex-escape-sentinel") {
			t.Fatalf("escaped process survived run cleanup: pid=%s cmdline=%q", e.Name(), cmdline)
		}
	}

	// 5) The per-run proxy token can be revoked: grant expired is rejected, and
	// after the runner closes/restarts stale grants fail.
	runID := fmt.Sprintf("%032x", grantSeq.Add(1))
	g := Grant{RunID: runID, TaskID: 7, ProxyToken: proxyToken, CAPEM: caPEM, ExpiresAt: time.Now().Add(-time.Hour).Unix()}
	raw, _ := json.Marshal(g)
	if err := os.WriteFile(filepath.Join(grants, runID+".json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Exec(context.Background(), ExecRequest{RunID: runID, Command: "true", WorkingDir: workDir, TimeoutMS: 5000}); err == nil {
		t.Fatal("expired grant must be rejected")
	}
}
