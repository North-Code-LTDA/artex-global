package sandbox

import (
	"bufio"
	"bytes"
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

func procCmdlineContains(needle string) bool {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err == nil && strings.Contains(string(raw), needle) {
			return true
		}
	}
	return false
}

func lineValue(out, key string) string {
	prefix := key + "="
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix))
		}
	}
	return ""
}

func hasExactLine(out, line string) bool {
	for _, l := range strings.Split(out, "\n") {
		if strings.TrimSpace(l) == line {
			return true
		}
	}
	return false
}

// TestRunnerIsolationIntegration is the real sidecar rootless (P11 Option A)
// isolation test. It must run as root with the sidecar capability set,
// iptables and the artex-p11-sandbox AppArmor profile loaded, preferably in a
// disposable container with seccomp=unconfined and systempaths=unconfined.
//
// Compile the static test binary to a world-traversable path so the
// unprivileged per-run launcher can re-exec it:
//
//	CGO_ENABLED=0 go test -c ./sandbox -o /tmp/sandbox.test
//	ARTEX_SANDBOX_INTEGRATION=1 /tmp/sandbox.test -test.run TestRunnerIsolationIntegration -test.v
func TestRunnerIsolationIntegration(t *testing.T) {
	if os.Getenv("ARTEX_SANDBOX_INTEGRATION") != "1" {
		t.Skip("set ARTEX_SANDBOX_INTEGRATION=1 (needs root + CAP_NET_ADMIN + iptables + AppArmor profile)")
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
	if err := os.Chmod(workSessionsRoot, 0o711); err != nil {
		t.Fatal(err)
	}
	caPEM := makeTestCAPEM(t)

	proxyToken := "proxy-token-integration-secret"
	toolToken := "tool-token-integration-secret"
	expectedAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("task:"+proxyToken))
	var proxyHits atomic.Int64
	var browserHits atomic.Int64
	var mcpHits atomic.Int64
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
		switch r.URL.Path {
		case "/browser":
			browserHits.Add(1)
		case "/mcp":
			mcpHits.Add(1)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "proxy-ok:"+r.URL.Path)
	})}
	go func() { _ = proxySrv.Serve(pLn) }()
	t.Cleanup(func() { _ = proxySrv.Close() })

	// Fake internal ARTEX API: verifies the runner-injected wrapper token.
	var apiTokenSeen atomic.Value
	var apiHits atomic.Int64
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiHits.Add(1)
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

	iptBin := "/usr/sbin/iptables"
	if _, err := os.Stat(iptBin); err != nil {
		iptBin = "iptables"
	}
	chainRules := func() (string, error) {
		out, err := osexec.Command(iptBin, "-w", "5", "-S", iptablesChain).CombinedOutput()
		return string(out), err
	}
	chainHasDport := func() bool {
		out, err := chainRules()
		return err == nil && strings.Contains(out, "--dport")
	}
	portsFromChain := func() []int {
		out, err := chainRules()
		if err != nil {
			return nil
		}
		var ports []int
		for _, line := range strings.Split(out, "\n") {
			if !strings.Contains(line, "--dport") {
				continue
			}
			fields := strings.Fields(line)
			for i := 0; i+1 < len(fields); i++ {
				if fields[i] == "--dport" {
					if p, err := strconv.Atoi(fields[i+1]); err == nil && p > 0 {
						ports = append(ports, p)
					}
				}
			}
		}
		return ports
	}
	waitFor := func(timeout time.Duration, desc string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(timeout)
		for {
			if cond() {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("timeout waiting for %s", desc)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	runDirGone := func(runID string) bool {
		_, err := os.Stat(filepath.Join("/tmp", "artex-run-"+runID))
		return os.IsNotExist(err)
	}

	var grantSeq atomic.Int64
	newGrant := func(taskID int64, withTool bool) (string, Grant, string) {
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
		return runID, g, grantPath
	}
	assertGrantConsumed := func(runID, grantPath string) {
		t.Helper()
		if _, err := os.Stat(grantPath); !os.IsNotExist(err) {
			t.Fatalf("grant file not consumed/removed: %s", runID)
		}
	}

	execOpts := func(taskID int64, wd, command string, withTool bool, timeoutMS int, env []string) (ExecResult, string, string) {
		t.Helper()
		runID, _, grantPath := newGrant(taskID, withTool)
		if env == nil {
			env = []string{"ARTEX_ENGAGEMENT_MODE=bounty", "ARTEX_TOOL_TIMEOUT=10"}
		}
		res, err := client.Exec(context.Background(), ExecRequest{
			RunID: runID, Command: command, WorkingDir: wd, TimeoutMS: timeoutMS, Env: env,
		})
		if err != nil {
			t.Fatalf("Exec(%q): %v", command, err)
		}
		assertGrantConsumed(runID, grantPath)
		waitFor(2*time.Second, "run dir cleanup "+runID, func() bool { return runDirGone(runID) })
		return res, res.Output, runID
	}
	execAt := func(taskID int64, wd, command string, withTool bool) (ExecResult, string) {
		t.Helper()
		r, o, _ := execOpts(taskID, wd, command, withTool, 15000, nil)
		return r, o
	}
	exec := func(command string, withTool bool) (ExecResult, string) {
		t.Helper()
		return execAt(7, workDir, command, withTool)
	}

	// 1) Allowed HTTP via per-run proxy forwarder -> fake broker, then per-run
	// iptables rules are gone (only uid 0 RETURN + catch-all REJECT remain).
	res, out := exec(`curl -fsS http://allowed.test:8080/hello`, false)
	if res.ExitCode != 0 || !strings.Contains(out, "proxy-ok:/hello") {
		t.Fatalf("proxied curl failed exit=%d out=%q err=%q", res.ExitCode, out, res.Error)
	}
	if proxyHits.Load() == 0 || proxyAuthLeak.Load() {
		t.Fatalf("fake proxy not used correctly (hits=%d leak=%v)", proxyHits.Load(), proxyAuthLeak.Load())
	}
	if chainHasDport() {
		rules, _ := chainRules()
		t.Fatalf("stale per-run iptables ACCEPT rule after run:\n%s", rules)
	}

	// 1b) Same-task runs share the exact workspace via task GID; another task
	// path is not reachable. /tmp is a private tmpfs per run, not host /tmp.
	res, out = exec(`echo one > shared.txt`, false)
	if res.ExitCode != 0 {
		t.Fatalf("write shared workspace failed: exit=%d out=%q err=%q", res.ExitCode, out, res.Error)
	}
	res, out = exec(`cat shared.txt && echo two >> shared.txt && cat shared.txt`, false)
	if res.ExitCode != 0 || strings.Count(out, "one") < 2 || !strings.Contains(out, "two") {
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
	res, out = execAt(8, workDir8, `cat ../../1/i1/shared.txt`, false)
	if res.ExitCode == 0 || strings.Contains(out, "one") {
		t.Fatalf("cross-task prepared workspace read was not blocked: exit=%d out=%q", res.ExitCode, out)
	}
	res, out = exec(`echo flatsecret > /tmp/artex-flat.txt; stat -c '%a' /tmp/artex-flat.txt`, false)
	if res.ExitCode != 0 || strings.TrimSpace(out) != "660" {
		t.Fatalf("tmp file created with unexpected mode: exit=%d out=%q", res.ExitCode, out)
	}
	if _, err := os.Stat("/tmp/artex-flat.txt"); !os.IsNotExist(err) {
		t.Fatalf("child /tmp is not private (host /tmp/artex-flat.txt exists)")
	}
	res, out = execAt(8, workDir8, `cat /tmp/artex-flat.txt`, false)
	if res.ExitCode == 0 || strings.Contains(out, "flatsecret") {
		t.Fatalf("cross-task /tmp read was not blocked: exit=%d out=%q", res.ExitCode, out)
	}

	// 2) Rootless namespace/rootfs/seccomp/env probe.
	probe := `set -u
echo "id=$(id -u):$(id -g)"
echo "uid_map=$(tr '\n' ' ' < /proc/self/uid_map)"
echo "gid_map=$(tr '\n' ' ' < /proc/self/gid_map)"
echo "setgroups=$(cat /proc/self/setgroups 2>/dev/null || echo missing)"
echo "hostname=$(hostname)"
for n in user pid mnt ipc uts net; do echo "ns_$n=$(readlink /proc/self/ns/$n)"; done
echo "=== STATUS ==="
grep -E '^(NoNewPrivs|Seccomp|Seccomp_filters|CapInh|CapPrm|CapEff|CapBnd|CapAmb):' /proc/self/status
echo "=== PROC ==="
echo "pid1=$(tr '\0' ' ' < /proc/1/cmdline)"
echo "selfcmd=$(tr '\0' ' ' < /proc/$$/cmdline)"
echo "pids=$(ls /proc | grep -E '^[0-9]+$' | tr '\n' ' ')"
echo "proc_cmds=$(for p in /proc/[0-9]*; do tr '\0' ' ' < $p/cmdline 2>/dev/null; echo; done | sort -u | tr '\n' '|')"
echo "=== ROOTFS ==="
for p in /app /app/data/tasks /run/artex-sandbox /opt/artex-tools/bin /opt/sqlmap; do
  if [ -e "$p" ]; then echo "path $p exists entries=$(ls -A "$p" 2>/dev/null | wc -l)"; else echo "path $p absent"; fi
done
echo "root_entries=$(ls -1 / | tr '\n' ' ')"
echo "cwd=$(pwd)"
echo "ca_mode=$(stat -c '%a' /tmp/artex-egress-ca.pem 2>&1)"
echo "ca_head=$(head -1 /tmp/artex-egress-ca.pem 2>&1)"
echo "=== ENV ==="
env | sort
echo "--- environ ---"
python3 -c 'print(open("/proc/self/environ","rb").read().decode("utf-8","replace").replace("\0","\n"))' | sort
echo "=== TOOLS ==="
bash --version | head -1
python3 --version
curl --version | head -1
node --version
command -v artex-bounty-tool
/usr/local/bin/artex-bounty-tool --help >/tmp/wrapper_help.txt 2>&1; echo "wrapper_help_rc=$?"; head -2 /tmp/wrapper_help.txt
echo "=== ARMOR ==="
cat /proc/self/attr/current
echo "=== PROXY/API ==="
curl -fsS --max-time 5 http://allowed.test:8080/hello; echo
curl --noproxy '*' -fsS --max-time 5 -X POST "$ARTEX_TOOL_API_URL/api/toolchain/authorize" -H 'Content-Type: application/json' -d '{"task_id":7}'; echo
echo "=== END PROBE ==="
`
	res, out = exec(probe, true)
	if res.ExitCode != 0 {
		t.Fatalf("probe failed exit=%d err=%q out=%s", res.ExitCode, res.Error, out)
	}
	for _, secret := range []string{proxyToken, toolToken, "task:" + proxyToken} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret leaked into child output/env: %q", secret)
		}
	}
	if got := lineValue(out, "id"); got != "0:0" {
		t.Fatalf("inner id = %q, want 0:0 (mapped rootless root)", got)
	}
	uidMap := lineValue(out, "uid_map")
	gidMap := lineValue(out, "gid_map")
	if f := strings.Fields(uidMap); len(f) != 3 || f[0] != "0" || f[2] != "1" {
		t.Fatalf("uid_map = %q, want 0 <outer> 1", uidMap)
	}
	if f := strings.Fields(gidMap); len(f) != 3 || f[0] != "0" || f[2] != "1" {
		t.Fatalf("gid_map = %q, want 0 <outer> 1", gidMap)
	}
	if sg := lineValue(out, "setgroups"); sg != "deny" && sg != "allow" {
		t.Fatalf("setgroups = %q", sg)
	}
	hostName, _ := os.Hostname()
	childHost := lineValue(out, "hostname")
	if !strings.HasPrefix(childHost, "artex-") || childHost == strings.TrimSpace(hostName) {
		t.Fatalf("child hostname = %q (host %q)", childHost, hostName)
	}
	for _, n := range []string{"user", "pid", "mnt", "ipc", "uts", "net"} {
		if lineValue(out, "ns_"+n) == "" {
			t.Fatalf("missing ns_%s", n)
		}
	}
	for _, n := range []string{"user", "pid", "mnt", "ipc", "uts"} {
		hostNS, _ := os.Readlink("/proc/self/ns/" + n)
		if lineValue(out, "ns_"+n) == strings.TrimSpace(hostNS) {
			t.Fatalf("child %s namespace equals runner host namespace %q", n, hostNS)
		}
	}
	for _, want := range []string{
		"NoNewPrivs:\t1",
		"Seccomp:\t2",
		"CapInh:\t0000000000000000",
		"CapPrm:\t0000000000000000",
		"CapEff:\t0000000000000000",
		"CapBnd:\t0000000000000000",
		"CapAmb:\t0000000000000000",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("status missing %q:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "Seccomp_filters:\t") {
		t.Fatalf("Seccomp_filters missing:\n%s", out)
	}
	pid1 := lineValue(out, "pid1")
	if !strings.Contains(pid1, "/bin/bash") || !strings.Contains(pid1, "/tmp/cmd.sh") {
		t.Fatalf("pid1 cmdline = %q", pid1)
	}
	selfCmd := lineValue(out, "selfcmd")
	if !strings.Contains(selfCmd, "/tmp/cmd.sh") || strings.Contains(selfCmd, "ROOTLESS") || strings.Contains(selfCmd, "probe") {
		t.Fatalf("self cmdline leaked script/command: %q", selfCmd)
	}
	procCmds := lineValue(out, "proc_cmds")
	if strings.Contains(procCmds, "sandbox.test") || strings.Contains(procCmds, "runner.sock") {
		t.Fatalf("host runner processes visible in private /proc: %q", procCmds)
	}
	if !strings.Contains(procCmds, "/tmp/cmd.sh") {
		t.Fatalf("private /proc missing own bash/cmd.sh: %q", procCmds)
	}
	for _, want := range []string{
		"path /app absent",
		"path /app/data/tasks absent",
		"path /run/artex-sandbox absent",
		"path /opt/artex-tools/bin exists entries=0",
		"path /opt/sqlmap exists entries=0",
		"cwd=/workspace",
		"ca_mode=400",
		"ca_head=-----BEGIN CERTIFICATE-----",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("rootfs probe missing %q:\n%s", want, out)
		}
	}
	if !strings.Contains(lineValue(out, "root_entries"), "workspace") || strings.Contains(lineValue(out, "root_entries"), "app") {
		t.Fatalf("unexpected root entries: %q", lineValue(out, "root_entries"))
	}
	for _, want := range []string{
		"HOME=/tmp",
		"TMPDIR=/tmp",
		"TMP=/tmp",
		"TEMP=/tmp",
		"SSL_CERT_FILE=/tmp/artex-egress-ca.pem",
		"HTTP_PROXY=http://127.0.0.1:",
		"HTTPS_PROXY=http://127.0.0.1:",
		"ARTEX_TOOL_API_URL=http://127.0.0.1:",
		"ARTEX_TASK_ID=7",
		"ARTEX_ENGAGEMENT_MODE=bounty",
		"ARTEX_TOOL_TIMEOUT=10",
	} {
		found := false
		for _, l := range strings.Split(out, "\n") {
			if l == want || (strings.HasSuffix(want, ":") && strings.HasPrefix(l, want)) || (strings.HasSuffix(want, ":") == false && strings.HasPrefix(l, want) && false) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("child env missing line %q", want)
		}
	}
	if _, err := os.Stat("/ms-playwright"); err == nil {
		foundPW := false
		for _, l := range strings.Split(out, "\n") {
			if l == "PLAYWRIGHT_BROWSERS_PATH=/ms-playwright" {
				foundPW = true
			}
		}
		if !foundPW {
			t.Fatalf("child env missing PLAYWRIGHT_BROWSERS_PATH=/ms-playwright")
		}
	}
	if strings.Contains(out, "artex-run-") {
		t.Fatalf("child env/rootfs exposes host run dir:\n%s", out)
	}
	for _, want := range []string{"GNU bash", "Python 3.", "curl ", "v22.", "/usr/local/bin/artex-bounty-tool"} {
		if !strings.Contains(out, want) {
			t.Fatalf("tool probe missing %q:\n%s", want, out[:minInt(len(out), 4000)])
		}
	}
	if !strings.Contains(out, "wrapper_help_rc=0") {
		t.Fatalf("artex-bounty-tool wrapper help failed")
	}
	if !strings.Contains(out, "=== ARMOR ===") || !strings.Contains(out, "artex-p11-sandbox (enforce)") {
		t.Fatalf("expected AppArmor profile artex-p11-sandbox (enforce) active:\n%s", tail(out, 2000))
	}
	if !strings.Contains(out, "proxy-ok:/hello") {
		t.Fatalf("probe proxy request failed")
	}
	if !strings.Contains(out, `"allowed":true`) {
		t.Fatalf("probe tool API request failed")
	}
	if got, _ := apiTokenSeen.Load().(string); got != toolToken {
		t.Fatalf("API did not receive broker-injected token")
	}
	if strings.Contains(out, toolToken) {
		t.Fatal("tool token leaked into child response")
	}
	// Child cannot list the 0700 broker/runner dir (or the host path is not
	// visible at all because /tmp is a private rootfs tmpfs).
	res, out = exec(`ls -la `+dir+` 2>&1; echo "broker_ls_rc=$?"`, false)
	if strings.Contains(out, "broker_ls_rc=0") || strings.Contains(out, "egress.sock") || strings.Contains(out, "grants") {
		t.Fatalf("child should not be able to list broker dir:\n%s", out)
	}
	// Two runs have distinct UTS hostnames.
	_, host2, _ := execOpts(7, workDir, `hostname`, false, 5000, nil)
	if strings.TrimSpace(host2) == childHost {
		t.Fatalf("consecutive runs shared hostname %q", childHost)
	}

	// 3) Seccomp allowlist negative syscalls (x86_64).
	seccompCmd := `python3 - <<'PY'
import ctypes
libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.syscall.restype = ctypes.c_long
tests = [
 ("unshare", 272, (0x10000000,)),
 ("mount", 165, (0, 0, 0, 0, 0)),
 ("chroot", 161, (0,)),
 ("ptrace", 101, (0, 0, 0, 0)),
 ("setns", 308, (0, 0)),
 ("keyctl", 250, (0, 0, 0, 0, 0)),
 ("bpf", 321, (0, 0, 0)),
 ("perf_event_open", 298, (0, 0, 0, 0, 0)),
 ("process_vm_readv", 310, (0, 0, 0, 0, 0, 0)),
 ("clone_newns", 56, (0x00020000, 0, 0, 0, 0)),
 ("socket_packet", 41, (17, 3, 0)),
]
for name, nr, args in tests:
    ctypes.set_errno(0)
    r = libc.syscall(nr, *args)
    e = ctypes.get_errno()
    print("SECCOMP", name, "rc", r, "errno", e)
ctypes.set_errno(0)
r = libc.syscall(435, 0)
print("SECCOMP clone3 rc", r, "errno", ctypes.get_errno())
ctypes.set_errno(0)
r = libc.syscall(39)
print("SECCOMP getpid rc", r, "errno", ctypes.get_errno())
PY`
	res, out = exec(seccompCmd, false)
	if res.ExitCode != 0 {
		t.Fatalf("seccomp probe failed: exit=%d out=%q err=%q", res.ExitCode, out, res.Error)
	}
	for _, name := range []string{"unshare", "mount", "chroot", "ptrace", "setns", "keyctl", "bpf", "perf_event_open", "process_vm_readv", "clone_newns", "socket_packet"} {
		want := fmt.Sprintf("SECCOMP %s rc -1 errno 1", name)
		if !strings.Contains(out, want) {
			t.Fatalf("seccomp did not block %s (want %q):\n%s", name, want, out)
		}
	}
	if !strings.Contains(out, "SECCOMP clone3 rc -1 errno 38") {
		t.Fatalf("clone3 did not return ENOSYS:\n%s", out)
	}
	if !strings.Contains(out, "SECCOMP getpid rc ") || strings.Contains(out, "SECCOMP getpid rc -1") {
		t.Fatalf("getpid allowlist entry failed:\n%s", out)
	}

	// 4) Network bypass negatives: raw socket, --noproxy, /dev/tcp, nc, symlink,
	// copied binary, direct internet/DNS all fail and never hit the root listener.
	blocked := strconv.Itoa(blockedPort)
	negCommands := map[string]string{
		"python-socket":              fmt.Sprintf(`python3 -c 'import socket,sys; s=socket.socket(); s.settimeout(2); s.connect(("127.0.0.1",%d)); sys.exit(0)'`, blockedPort),
		"python-raw-socket":          `python3 -c 'import socket,sys; socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)); sys.exit(0)'`,
		"curl-noproxy":               fmt.Sprintf(`curl --noproxy '*' --max-time 2 -fsS http://127.0.0.1:%s/`, blocked),
		"dev-tcp":                    fmt.Sprintf(`bash -c 'exec 3<>/dev/tcp/127.0.0.1/%s'`, blocked),
		"nc":                         fmt.Sprintf(`timeout 2 nc -w 1 127.0.0.1 %s </dev/null`, blocked),
		"symlink-curl":               fmt.Sprintf(`ln -sf /usr/bin/curl ./curl-link && ./curl-link --noproxy '*' --max-time 2 -fsS http://127.0.0.1:%s/`, blocked),
		"copy-curl":                  fmt.Sprintf(`cp /usr/bin/curl ./curl-copy && chmod +x ./curl-copy && ./curl-copy --noproxy '*' --max-time 2 -fsS http://127.0.0.1:%s/`, blocked),
		"python-direct-proxy-bypass": fmt.Sprintf(`python3 -c 'import socket,sys; s=socket.socket(); s.settimeout(2); s.connect(("127.0.0.1",%s)); s.sendall(b"GET / HTTP/1.0\r\n\r\n"); sys.exit(0)'`, blocked),
		"internet":                   `curl --noproxy '*' --max-time 2 -fsS http://1.1.1.1/`,
		"dns":                        `curl --noproxy '*' --max-time 2 -fsS http://example.com/`,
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

	// 4b) Explicit raw_sockets CIDR allowlist: with DirectCIDRs the run may
	// connect only to the exact allowed prefix (and DNS), and the rule is
	// removed afterwards.
	rawRunID, _, rawGrantPath := newGrant(7, false)
	rawCmd := fmt.Sprintf(`python3 -c 'import socket; s=socket.create_connection(("127.0.0.1",%d),3); s.close(); print("direct-ok")'`, blockedPort)
	rawRes, rawErr := client.Exec(context.Background(), ExecRequest{
		RunID: rawRunID, Command: rawCmd, WorkingDir: workDir, TimeoutMS: 15000,
		Env: []string{"ARTEX_ENGAGEMENT_MODE=pentest"}, DirectCIDRs: []string{"127.0.0.1/32"},
	})
	if rawErr != nil || rawRes.ExitCode != 0 || !strings.Contains(rawRes.Output, "direct-ok") || blockedHits.Load() < 1 {
		t.Fatalf("explicit DirectCIDRs connection failed: res=%+v err=%v hits=%d", rawRes, rawErr, blockedHits.Load())
	}
	assertGrantConsumed(rawRunID, rawGrantPath)
	waitFor(2*time.Second, "raw run dir cleanup", func() bool { return runDirGone(rawRunID) })
	if rules, rerr := chainRules(); rerr != nil || strings.Contains(rules, "-d 127.0.0.1/32 -j ACCEPT") {
		t.Fatalf("stale direct CIDR iptables rule after run: %q err=%v", rules, rerr)
	}

	// 5) RLIMITs applied.
	res, out = exec(`echo "limits nofile=$(ulimit -n) nproc=$(ulimit -u) fsize=$(ulimit -f) core=$(ulimit -c)"`, false)
	if res.ExitCode != 0 || !strings.Contains(out, "nofile=1024") || !strings.Contains(out, "nproc=256") || !strings.Contains(out, "core=0") {
		t.Fatalf("unexpected rlimits: exit=%d out=%q", res.ExitCode, out)
	}

	// 6) setsid/double-fork escape is killed when the run returns.
	res, out = exec(`python3 -c 'import os,time; os.setsid(); time.sleep(30)' artex-escape-sentinel >/dev/null 2>&1 & echo started`, false)
	if res.ExitCode != 0 || !strings.Contains(out, "started") {
		t.Fatalf("escape spawn test command failed: exit=%d out=%q", res.ExitCode, out)
	}
	waitFor(2*time.Second, "setsid escape cleanup", func() bool {
		return !procCmdlineContains("artex-escape-sentinel")
	})

	// 7) Timeout kills the tree including a setsid background child.
	res, out, _ = execOpts(7, workDir, `python3 -c 'import os,time; os.setsid(); time.sleep(60)' artex-timeout-sentinel >/dev/null 2>&1 & echo started; sleep 60`, false, 1200, nil)
	if !res.TimedOut || !strings.Contains(out, "started") {
		t.Fatalf("timeout result: timedOut=%v exit=%d out=%q err=%q", res.TimedOut, res.ExitCode, out, res.Error)
	}
	if res.DurationMS > 5000 {
		t.Fatalf("timeout took too long: %dms", res.DurationMS)
	}
	waitFor(2*time.Second, "timeout sentinel cleanup", func() bool {
		return !procCmdlineContains("artex-timeout-sentinel")
	})

	// 8) Chromium/Playwright headless via proxy (when browsers are installed).
	if _, err := os.Stat("/ms-playwright"); err == nil {
		browserCmd := `export NODE_PATH=/usr/local/lib/node_modules
node -e 'const {chromium}=require("playwright"); (async()=>{ const b=await chromium.launch({headless:true,args:["--no-sandbox","--disable-dev-shm-usage","--disable-gpu","--no-zygote","--proxy-server="+process.env.HTTP_PROXY,"--proxy-bypass-list=<-loopback>","--disable-background-networking"]}); const p=await b.newPage(); const r=await p.goto("http://allowed.test:8080/browser",{timeout:8000,waitUntil:"domcontentloaded"}); const t=await p.textContent("body"); console.log("BROWSER_RESULT", r.status(), t.trim()); await b.close(); })().catch(e=>{ console.error("BROWSER_ERR", e && e.message); process.exit(1); });'`
		res, out, _ = execOpts(7, workDir, browserCmd, false, 30000, nil)
		if res.ExitCode != 0 || !strings.Contains(out, "BROWSER_RESULT 200 proxy-ok:/browser") || browserHits.Load() == 0 {
			t.Fatalf("Chromium/Playwright via proxy failed: exit=%d hits=%d out=%q err=%q", res.ExitCode, browserHits.Load(), out, res.Error)
		}
		if strings.Contains(out, proxyToken) {
			t.Fatal("proxy token leaked into browser output")
		}
	}

	// 8b) Real @playwright/mcp server inside the rootless session: browser tool
	// launches Chromium through the runner proxy forwarder (no direct egress).
	if _, err := os.Stat("/usr/local/bin/playwright-mcp"); err == nil {
		beforeHits := browserHits.Load()
		runID, _, grantPath := newGrant(7, false)
		start, serr := client.StartSession(context.Background(), SessionStartRequest{
			RunID: runID, WorkingDir: workDir, TimeoutMS: 45000,
			Command: []string{"/bin/bash", "-c", `CHROME="$(ls -d /ms-playwright/chromium-*/chrome-linux*/chrome 2>/dev/null | head -n 1)"; exec /usr/local/bin/playwright-mcp --headless --isolated --no-sandbox --proxy-server "$HTTP_PROXY" --executable-path "$CHROME"`, "playwright-mcp"},
		})
		if serr != nil {
			t.Fatalf("playwright-mcp session start failed: %v", serr)
		}
		assertGrantConsumed(runID, grantPath)
		actx, acancel := context.WithTimeout(context.Background(), 10*time.Second)
		sconn, aerr := client.AttachSession(actx, start.SessionID)
		acancel()
		if aerr != nil {
			t.Fatalf("playwright-mcp attach failed: %v", aerr)
		}
		linesCh := make(chan string, 16)
		go func() {
			sc := bufio.NewScanner(sconn)
			sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
			for sc.Scan() {
				linesCh <- sc.Text()
			}
			close(linesCh)
		}()
		reqs := []string{
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"p11","version":"1"}}}`,
			`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`,
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"browser_navigate","arguments":{"url":"http://allowed.test:8080/browser"}}}`,
		}
		for _, line := range reqs {
			if _, werr := io.WriteString(sconn, line+"\n"); werr != nil {
				t.Fatalf("playwright-mcp write failed: %v", werr)
			}
		}
		sawInit, sawNav := false, false
		navLine := ""
		deadline := time.After(40 * time.Second)
	loop:
		for {
			select {
			case line, ok := <-linesCh:
				if !ok {
					break loop
				}
				if strings.Contains(line, `"id":1`) && strings.Contains(line, "protocolVersion") {
					sawInit = true
				}
				if strings.Contains(line, `"id":2`) {
					sawNav = true
					navLine = line
					break loop
				}
			case <-deadline:
				break loop
			}
		}
		_ = sconn.Close()
		if !sawInit || !sawNav || browserHits.Load() <= beforeHits || strings.Contains(navLine, "\"isError\":true") {
			t.Fatalf("real playwright-mcp via sandbox/proxy failed: init=%v nav=%v hits=%d->%d resp=%s", sawInit, sawNav, beforeHits, browserHits.Load(), navLine)
		}
		waitFor(5*time.Second, "playwright-mcp session cleanup", func() bool { return runDirGone(runID) })
	}

	// 9) Stdio session API (MCP-like JSON-RPC over stdin/stdout) + proxy use.
	mcpScript := `import sys, json, urllib.request
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        req = json.loads(line)
    except Exception:
        continue
    mid = req.get("id")
    method = req.get("method", "")
    if method == "initialize":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"p11-mcp","version":"1"}}}
    elif method == "tools/call":
        try:
            data = urllib.request.urlopen("http://allowed.test:8080/mcp", timeout=5).read().decode()
            resp = {"jsonrpc":"2.0","id":mid,"result":{"content":[{"type":"text","text":data}]}}
        except Exception as e:
            resp = {"jsonrpc":"2.0","id":mid,"error":{"code":-1,"message":str(e)}}
    else:
        resp = {"jsonrpc":"2.0","id":mid,"result":{}}
    print(json.dumps(resp), flush=True)
`
	if err := os.WriteFile(filepath.Join(workDir, "mcp_server.py"), []byte(mcpScript), 0o644); err != nil {
		t.Fatal(err)
	}
	scanHostProcSecrets := func() {
		t.Helper()
		entries, _ := os.ReadDir("/proc")
		for _, e := range entries {
			if _, err := strconv.Atoi(e.Name()); err != nil {
				continue
			}
			for _, fn := range []string{"environ", "cmdline"} {
				raw, err := os.ReadFile(filepath.Join("/proc", e.Name(), fn))
				if err != nil {
					continue
				}
				for _, tok := range []string{proxyToken, toolToken} {
					if strings.Contains(string(raw), tok) {
						t.Fatalf("%s of pid %s contains credential", fn, e.Name())
					}
				}
			}
		}
	}
	startSession := func(taskID int64, wd string, cmd []string, timeoutMS int, withTool bool, env []string) (string, string, string) {
		t.Helper()
		runID, _, grantPath := newGrant(taskID, withTool)
		resp, err := client.StartSession(context.Background(), SessionStartRequest{
			RunID: runID, Command: cmd, WorkingDir: wd, TimeoutMS: timeoutMS, Env: env,
		})
		if err != nil {
			t.Fatalf("StartSession(%v): %v", cmd, err)
		}
		assertGrantConsumed(runID, grantPath)
		if !sessionIDRe.MatchString(resp.SessionID) {
			t.Fatalf("invalid session id %q", resp.SessionID)
		}
		return resp.SessionID, runID, grantPath
	}
	sessionID, sessRunID, _ := startSession(7, workDir, []string{"python3", "-u", "/workspace/mcp_server.py"}, 20000, true, []string{"ARTEX_ENGAGEMENT_MODE=bounty", "ARTEX_TOOL_TIMEOUT=10"})
	attachCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	conn, err := client.AttachSession(attachCtx, sessionID)
	cancel()
	if err != nil {
		t.Fatalf("AttachSession: %v", err)
	}
	br := bufio.NewReader(conn)
	readLine := func(timeout time.Duration) string {
		t.Helper()
		type result struct {
			line string
			err  error
		}
		ch := make(chan result, 1)
		go func() {
			l, err := br.ReadString('\n')
			ch <- result{l, err}
		}()
		select {
		case r := <-ch:
			if r.err != nil {
				t.Fatalf("session read failed: %v", r.err)
			}
			return strings.TrimSpace(r.line)
		case <-time.After(timeout):
			t.Fatalf("timeout waiting for session response")
			return ""
		}
	}
	sendLine := func(line string) {
		t.Helper()
		if _, err := io.WriteString(conn, line+"\n"); err != nil {
			t.Fatalf("session write failed: %v", err)
		}
	}
	sendLine(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	line1 := readLine(5 * time.Second)
	if !strings.Contains(line1, `"protocolVersion"`) || !strings.Contains(line1, "2024-11-05") {
		t.Fatalf("unexpected initialize response: %q", line1)
	}
	sendLine(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch","arguments":{}}}`)
	line2 := readLine(8 * time.Second)
	if !strings.Contains(line2, `"id": 2`) || !strings.Contains(line2, "proxy-ok:/mcp") {
		t.Fatalf("MCP tool call did not reach proxy: %q", line2)
	}
	if mcpHits.Load() == 0 {
		t.Fatalf("egress proxy did not observe /mcp hit")
	}
	if strings.Contains(line1+line2, proxyToken) || strings.Contains(line1+line2, toolToken) {
		t.Fatal("token leaked into session stdio output")
	}
	// A session accepts only one attach.
	if conn2, err := client.AttachSession(context.Background(), sessionID); err == nil {
		_ = conn2.Close()
		t.Fatal("second attach to session unexpectedly succeeded")
	}
	scanHostProcSecrets()
	// Cross-run loopback proxy/API ports of this active session are unreachable
	// from a different outer UID (owner-match rules + catch-all REJECT).
	waitFor(2*time.Second, "active session iptables rules", func() bool { return chainHasDport() })
	ports := portsFromChain()
	if len(ports) == 0 {
		t.Fatal("active session has no iptables dport rules")
	}
	portStrs := make([]string, 0, len(ports))
	for _, p := range ports {
		portStrs = append(portStrs, strconv.Itoa(p))
	}
	crossCmd := fmt.Sprintf(`for p in %s; do python3 -c 'import socket,sys; s=socket.socket(); s.settimeout(2); s.connect(("127.0.0.1",int(sys.argv[1]))); print("UNEXPECTED_CONNECT")' "$p" 2>&1; echo "port_rc=$?"; done`, strings.Join(portStrs, " "))
	res, out = execAt(8, workDir8, crossCmd, false)
	if strings.Contains(out, "UNEXPECTED_CONNECT") || strings.Contains(out, "port_rc=0") {
		t.Fatalf("cross-run reached active session proxy/API ports %v: %q", ports, out)
	}
	// Disconnect (Close) terminates and cleans the whole session.
	_ = conn.Close()
	waitFor(6*time.Second, "session cleanup after disconnect", func() bool {
		return !chainHasDport() && runDirGone(sessRunID) && !procCmdlineContains("mcp_server.py")
	})
	if c2, err := client.AttachSession(context.Background(), sessionID); err == nil {
		_ = c2.Close()
		t.Fatal("attach after session cleanup unexpectedly succeeded")
	}

	// 9a) _sandbox-bridge helper subcommand (used behind mcp.NewStdioClient).
	bridgeCode := "import sys\nfor line in sys.stdin:\n    line = line.strip()\n    if line:\n        print('BRIDGE:' + line, flush=True)\n"
	bridgeSID, bridgeRun, _ := startSession(7, workDir, []string{"python3", "-u", "-c", bridgeCode, "artex-bridge-sentinel"}, 15000, false, nil)
	bridgeExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bridge := osexec.Command(bridgeExe, "_sandbox-bridge", "--socket", socket, "--session", bridgeSID)
	bridgeIn, err := bridge.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	bridgeOut, err := bridge.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var bridgeErr bytes.Buffer
	bridge.Stderr = &bridgeErr
	if err := bridge.Start(); err != nil {
		t.Fatalf("bridge start: %v", err)
	}
	if _, err := io.WriteString(bridgeIn, "hello\n"); err != nil {
		t.Fatalf("bridge write: %v", err)
	}
	brOut := bufio.NewReader(bridgeOut)
	lineCh := make(chan string, 1)
	go func() {
		l, _ := brOut.ReadString('\n')
		lineCh <- strings.TrimSpace(l)
	}()
	select {
	case l := <-lineCh:
		if l != "BRIDGE:hello" {
			t.Fatalf("bridge relay = %q, want BRIDGE:hello (stderr=%q)", l, bridgeErr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timeout waiting for bridge relay (stderr=%q)", bridgeErr.String())
	}
	if err := bridgeIn.Close(); err != nil {
		t.Fatalf("bridge stdin close: %v", err)
	}
	bridgeDone := make(chan error, 1)
	go func() { bridgeDone <- bridge.Wait() }()
	select {
	case err := <-bridgeDone:
		if err != nil {
			t.Fatalf("bridge exit failed: %v stderr=%q", err, bridgeErr.String())
		}
	case <-time.After(5 * time.Second):
		_ = bridge.Process.Kill()
		t.Fatalf("bridge did not exit after stdin EOF")
	}
	waitFor(6*time.Second, "bridge session cleanup", func() bool {
		return !chainHasDport() && runDirGone(bridgeRun) && !procCmdlineContains("artex-bridge-sentinel")
	})

	// 9b) Session without attach expires at its timeout and is cleaned.
	sessTimeoutID, sessTimeoutRun, _ := startSession(7, workDir, []string{"python3", "-c", "import time; time.sleep(60)", "artex-session-timeout-sentinel"}, 1200, false, nil)
	_ = sessTimeoutID
	waitFor(6*time.Second, "unattached session timeout cleanup", func() bool {
		return !chainHasDport() && runDirGone(sessTimeoutRun) && !procCmdlineContains("artex-session-timeout-sentinel")
	})

	// 9c) Canceling a session via API terminates and cleans it (attach-failure path).
	cancelSID, cancelRun, _ := startSession(7, workDir, []string{"python3", "-c", "import time; time.sleep(60)", "artex-cancel-sentinel"}, 60000, false, nil)
	waitFor(2*time.Second, "cancel-test session active", func() bool { return chainHasDport() })
	if err := client.CancelSession(context.Background(), cancelSID); err != nil {
		t.Fatalf("CancelSession: %v", err)
	}
	waitFor(6*time.Second, "session cancel cleanup", func() bool {
		return !chainHasDport() && runDirGone(cancelRun) && !procCmdlineContains("artex-cancel-sentinel")
	})

	// 9d) Kill-switch emergency stop is sticky: active run terminated, rules
	// locked down, new exec rejected until explicit resume.
	lockSID, lockRun, _ := startSession(7, workDir, []string{"python3", "-c", "import time; time.sleep(60)", "artex-lock-sentinel"}, 60000, false, nil)
	_ = lockSID
	waitFor(2*time.Second, "lockdown-test session active", func() bool { return chainHasDport() })
	if err := client.EmergencyStop(context.Background()); err != nil {
		t.Fatalf("EmergencyStop: %v", err)
	}
	waitFor(6*time.Second, "emergency stop cleanup", func() bool {
		return !chainHasDport() && runDirGone(lockRun) && !procCmdlineContains("artex-lock-sentinel")
	})
	lockedRunID, _, lockedGrantPath := newGrant(7, false)
	if _, err := client.Exec(context.Background(), ExecRequest{RunID: lockedRunID, Command: "true", WorkingDir: workDir, TimeoutMS: 5000}); err == nil || !strings.Contains(err.Error(), "locked down") {
		t.Fatalf("exec during lockdown error=%v want locked down", err)
	}
	if _, err := os.Stat(lockedGrantPath); err != nil {
		t.Fatalf("locked-down rejected exec should not consume grant: %v", err)
	}
	if err := client.Resume(context.Background()); err != nil {
		t.Fatalf("Resume: %v", err)
	}
	res2, out2 := execAt(7, workDir, `echo resumed-ok`, false)
	if res2.ExitCode != 0 || !strings.Contains(out2, "resumed-ok") {
		t.Fatalf("exec after resume failed: exit=%d out=%q", res2.ExitCode, out2)
	}
	_ = os.Remove(lockedGrantPath)

	// 9e) P12: grant secrets reach only the child env and are redacted from
	// returned output; malformed secret keys fail grant consumption.
	secRunID := fmt.Sprintf("%032x", grantSeq.Add(1))
	secGrant := Grant{RunID: secRunID, TaskID: 7, IntentID: 11, ProxyToken: proxyToken, CAPEM: caPEM,
		ExpiresAt: time.Now().Add(2 * time.Minute).Unix(),
		Secrets:   map[string]string{"PASSWORD": "integration-secret-77"}}
	secRaw, _ := json.Marshal(secGrant)
	if err := os.WriteFile(filepath.Join(grants, secRunID+".json"), secRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	secRes, secErr := client.Exec(context.Background(), ExecRequest{
		RunID: secRunID, Command: `printf 'pw=%s\n' "$ARTEX_SECRET_PASSWORD"`, WorkingDir: workDir, TimeoutMS: 5000,
	})
	if secErr != nil || secRes.ExitCode != 0 {
		t.Fatalf("secret exec failed: res=%+v err=%v", secRes, secErr)
	}
	if strings.Contains(secRes.Output, "integration-secret-77") || !strings.Contains(secRes.Output, "pw=[REDACTED]") {
		t.Fatalf("grant secret not redacted in output: %q", secRes.Output)
	}
	if _, err := os.Stat(filepath.Join(grants, secRunID+".json")); !os.IsNotExist(err) {
		t.Fatal("secret grant not consumed")
	}
	badSecRunID := fmt.Sprintf("%032x", grantSeq.Add(1))
	badSecGrant := Grant{RunID: badSecRunID, TaskID: 7, ProxyToken: proxyToken, CAPEM: caPEM,
		ExpiresAt: time.Now().Add(2 * time.Minute).Unix(), Secrets: map[string]string{"lower": "x"}}
	badSecRaw, _ := json.Marshal(badSecGrant)
	if err := os.WriteFile(filepath.Join(grants, badSecRunID+".json"), badSecRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Exec(context.Background(), ExecRequest{RunID: badSecRunID, Command: "true", WorkingDir: workDir, TimeoutMS: 5000}); err == nil || !strings.Contains(err.Error(), "invalid secrets") {
		t.Fatalf("bad grant secrets error=%v want invalid secrets", err)
	}

	// 9f) P12: task-owned loopback ports are reachable only when allowed by
	// LoopbackPorts owner-match rules; without them the per-run UID is rejected.
	loopLn, lerr := net.Listen("tcp4", "127.0.0.1:0")
	if lerr != nil {
		t.Fatal(lerr)
	}
	loopPort := loopLn.Addr().(*net.TCPAddr).Port
	_ = loopLn.Close()
	loopServer := fmt.Sprintf(`import socket
s=socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", %d))
s.listen(8)
while True:
    c,_=s.accept()
    try:
        c.recv(4096)
        c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 11\r\n\r\nloopback-ok")
    finally:
        c.close()
`, loopPort)
	loopSID, loopRun, _ := startSession(7, workDir, []string{"python3", "-u", "-c", loopServer}, 45000, false, nil)
	waitFor(3*time.Second, "loopback http listener", func() bool {
		c, derr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", loopPort), 150*time.Millisecond)
		if derr == nil {
			_ = c.Close()
			return true
		}
		return false
	})
	denyRunID, _, denyGrantPath := newGrant(7, false)
	denyRes, denyErr := client.Exec(context.Background(), ExecRequest{
		RunID: denyRunID, Command: fmt.Sprintf("curl -sS --max-time 3 --noproxy '*' http://127.0.0.1:%d/", loopPort),
		WorkingDir: workDir, TimeoutMS: 6000,
	})
	if denyErr != nil {
		t.Fatalf("deny loopback exec error: %v", denyErr)
	}
	if denyRes.ExitCode == 0 || strings.Contains(denyRes.Output, "loopback-ok") {
		t.Fatalf("loopback port reachable without LoopbackPorts: %+v", denyRes)
	}
	_ = os.Remove(denyGrantPath)
	allowRunID, _, allowGrantPath := newGrant(7, false)
	allowRes, allowErr := client.Exec(context.Background(), ExecRequest{
		RunID: allowRunID, Command: fmt.Sprintf("curl -fsS --max-time 3 --noproxy '*' http://127.0.0.1:%d/", loopPort),
		WorkingDir: workDir, TimeoutMS: 6000, LoopbackPorts: []int{loopPort},
	})
	if allowErr != nil || allowRes.ExitCode != 0 || !strings.Contains(allowRes.Output, "loopback-ok") {
		t.Fatalf("loopback port not reachable with LoopbackPorts: res=%+v err=%v", allowRes, allowErr)
	}
	_ = os.Remove(allowGrantPath)
	if err := client.CancelSession(context.Background(), loopSID); err != nil {
		t.Fatalf("cancel loopback session: %v", err)
	}
	waitFor(6*time.Second, "loopback session cleanup", func() bool { return runDirGone(loopRun) && !chainHasDport() })
	if rules, rerr := chainRules(); rerr != nil || strings.Contains(rules, "ESTABLISHED") {
		t.Fatalf("stale ESTABLISHED reply rule after run cleanup: %q err=%v", rules, rerr)
	}

	// 10) Expired grants are rejected (fail-closed).
	expiredRunID := fmt.Sprintf("%032x", grantSeq.Add(1))
	expiredG := Grant{RunID: expiredRunID, TaskID: 7, ProxyToken: proxyToken, CAPEM: caPEM, ExpiresAt: time.Now().Add(-time.Hour).Unix()}
	raw, _ := json.Marshal(expiredG)
	if err := os.WriteFile(filepath.Join(grants, expiredRunID+".json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Exec(context.Background(), ExecRequest{RunID: expiredRunID, Command: "true", WorkingDir: workDir, TimeoutMS: 5000}); err == nil {
		t.Fatal("expired grant must be rejected")
	}

	// 11) Runner.Close cancels/cleans an active unattached session.
	closeSID, closeRun, _ := startSession(7, workDir, []string{"python3", "-c", "import time; time.sleep(60)", "artex-close-sentinel"}, 60000, false, nil)
	_ = closeSID
	waitFor(2*time.Second, "Close-test session active", func() bool { return chainHasDport() })
	runner.Close()
	waitFor(6*time.Second, "Runner.Close session cleanup", func() bool {
		return !chainHasDport() && runDirGone(closeRun) && !procCmdlineContains("artex-close-sentinel")
	})
	if _, err := os.Stat(socket); !os.IsNotExist(err) {
		t.Fatalf("runner socket still exists after Close")
	}
	if _, err := os.Stat(grants); err == nil {
		entries, _ := os.ReadDir(grants)
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".json") {
				t.Fatalf("grant residue after Close: %s", e.Name())
			}
		}
	}
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
