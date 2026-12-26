package sandbox

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func startFakeUnixProxy(t *testing.T, token string) (sock string, seenAuth *[]string, mu *sync.Mutex) {
	t.Helper()
	dir := t.TempDir()
	sock = filepath.Join(dir, "egress.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		t.Fatal(err)
	}
	seen := []string{}
	var m sync.Mutex
	expected := "Basic " + base64.StdEncoding.EncodeToString([]byte("task:"+token))
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("Proxy-Authorization")
		m.Lock()
		seen = append(seen, got)
		m.Unlock()
		if r.Method == http.MethodConnect {
			if got != expected {
				w.Header().Set("Proxy-Authenticate", `Basic realm="test"`)
				w.WriteHeader(http.StatusProxyAuthRequired)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			c, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
			line, _ := rw.ReadString('\n')
			_, _ = io.WriteString(c, "echo:"+line)
			return
		}
		if got != expected {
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
	})
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock, &seen, &m
}

func TestProxyForwarderHTTPAndConnect(t *testing.T) {
	sock, seen, mu := startFakeUnixProxy(t, "proxy-secret-1")
	f, err := newProxyForwarder(sock, "proxy-secret-1")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	proxyURL, _ := url.Parse("http://" + f.ln.Addr().String())
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	// Use a raw loopback connection to avoid environment proxy/no_proxy and
	// verify plain HTTP proxy forwarding through the local forwarder.
	req, _ := http.NewRequest(http.MethodGet, "http://allowed.test:8080/hello", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("forwarded GET failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "proxy-ok:/hello" {
		t.Fatalf("forwarded response = %d %q", resp.StatusCode, body)
	}
	// Credential must be injected at the forwarder, not sent by the child.
	req2, _ := http.NewRequest(http.MethodGet, "http://allowed.test:8080/hello", nil)
	req2.Header.Set("Proxy-Authorization", "Basic forged")
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != 200 {
		t.Fatalf("forwarder did not overwrite client proxy auth: %d", resp2.StatusCode)
	}

	// CONNECT tunnel relay (fake upstream echoes one line after 200).
	conn, err := net.DialTimeout("tcp", f.ln.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\n\r\nPING\n")
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, "200") {
		t.Fatalf("CONNECT response line = %q err=%v", line, err)
	}
	// Consume header terminator.
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if l == "\r\n" {
			break
		}
	}
	echo, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if echo != "echo:PING\n" {
		t.Fatalf("tunnel echo = %q", echo)
	}

	mu.Lock()
	auths := append([]string(nil), (*seen)...)
	mu.Unlock()
	if len(auths) == 0 || auths[0] == "Basic forged" {
		t.Fatalf("upstream auth headers = %v", auths)
	}
	for _, a := range auths {
		if strings.Contains(a, "forged") {
			t.Fatalf("forged client auth leaked upstream: %v", auths)
		}
	}
}

func TestToolAPIForwarderInjectsTokenAndAllowlistsPaths(t *testing.T) {
	var gotToken, gotPath string
	var gotBody []byte
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotToken = r.Header.Get("X-ARTEX-Tool-Token")
		gotPath = r.URL.Path
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"allowed":true}`)
	}))
	defer upstream.Close()
	f, err := newToolAPIForwarder(upstream.URL, "wrapper-secret-2")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	resp, err := http.Post("http://"+f.ln.Addr().String()+"/api/toolchain/authorize", "application/json", strings.NewReader(`{"task_id":1}`))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(raw), `"allowed":true`) {
		t.Fatalf("forwarded tool API = %d %s", resp.StatusCode, raw)
	}
	if gotToken != "wrapper-secret-2" || gotPath != "/api/toolchain/authorize" || !strings.Contains(string(gotBody), `"task_id":1`) {
		t.Fatalf("upstream saw token=%q path=%q body=%s", gotToken, gotPath, gotBody)
	}
	// Disallowed path is never forwarded.
	resp2, err := http.Post("http://"+f.ln.Addr().String()+"/api/settings", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusNotFound {
		t.Fatalf("disallowed path status = %d, want 404", resp2.StatusCode)
	}
}

func TestBuildChildEnvStripsSecretsAndResetsProxy(t *testing.T) {
	env := buildChildEnv(&Grant{RunID: "abc", TaskID: 7, IntentID: 11}, []string{
		"ARTEX_ENGAGEMENT_MODE=bounty",
		"ARTEX_TOOL_TIMEOUT=30",
		"TOOL_FOO=bar",
		"ARTEX_TOOL_TOKEN=leak",
		"HTTP_PROXY=http://evil:1",
		"SSL_CERT_FILE=/etc/evil",
		"ARTEX_TASK_ID=999",
		"PLAYWRIGHT_BROWSERS_PATH=/ms-playwright",
	}, 3456, 4567)
	joined := strings.Join(env, "\n")
	for _, bad := range []string{"leak", "evil", "ARTEX_TOOL_TOKEN", "HTTP_PROXY=http://evil", "ARTEX_TASK_ID=999"} {
		if strings.Contains(joined, bad) {
			t.Fatalf("child env leaked %q:\n%s", bad, joined)
		}
	}
	for _, want := range []string{
		"HOME=/tmp",
		"TMPDIR=/tmp",
		"TMP=/tmp",
		"TEMP=/tmp",
		"HTTP_PROXY=http://127.0.0.1:3456",
		"HTTPS_PROXY=http://127.0.0.1:3456",
		"SSL_CERT_FILE=/tmp/artex-egress-ca.pem",
		"PLAYWRIGHT_BROWSERS_PATH=/ms-playwright",
		"ARTEX_TASK_ID=7",
		"ARTEX_INTENT_ID=11",
		"ARTEX_TOOL_API_URL=http://127.0.0.1:4567",
		"ARTEX_ENGAGEMENT_MODE=bounty",
		"ARTEX_TOOL_TIMEOUT=30",
		"TOOL_FOO=bar",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("child env missing %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "artex-run-") {
		t.Fatalf("child env must not reference host run dir:\n%s", joined)
	}
	// Debug JSON encoding of grant is never placed into env.
	if strings.Contains(joined, "proxy_token") {
		t.Fatal("grant leaked into env")
	}
}

func TestResolveArgvAbsoluteAndWorkspaceRelative(t *testing.T) {
	abs, err := resolveArgv([]string{"bash", "-c", "true"}, t.TempDir())
	if err != nil {
		t.Fatalf("resolve bash: %v", err)
	}
	if len(abs) != 3 || !strings.HasSuffix(abs[0], "/bash") || abs[1] != "-c" || abs[2] != "true" {
		t.Fatalf("resolved argv = %#v", abs)
	}
	rel, err := resolveArgv([]string{"./server.py", "--stdio"}, t.TempDir())
	if err != nil {
		t.Fatalf("resolve relative: %v", err)
	}
	if rel[0] != "/workspace/server.py" || rel[1] != "--stdio" {
		t.Fatalf("relative argv = %#v", rel)
	}
	if _, err := resolveArgv([]string{"/bin/echo", "hi"}, t.TempDir()); err != nil {
		t.Fatalf("absolute argv rejected: %v", err)
	}
	if _, err := resolveArgv([]string{"definitely-missing-cmd-p11"}, t.TempDir()); err == nil {
		t.Fatal("missing command must fail")
	}
}

func TestSessionClientValidatesIDsAndFailsClosed(t *testing.T) {
	c := NewClient("")
	if _, err := c.StartSession(context.Background(), SessionStartRequest{}); err == nil {
		t.Fatal("empty socket StartSession must fail closed")
	}
	if _, err := c.AttachSession(context.Background(), "0123456789abcdef0123456789abcdef"); err == nil {
		t.Fatal("empty socket AttachSession must fail closed")
	}
	if _, err := NewClient(filepath.Join(t.TempDir(), "s")).AttachSession(context.Background(), "not-a-session-id"); err == nil {
		t.Fatal("invalid session id must be rejected")
	}
}

func TestClientFailsClosedWithoutSocket(t *testing.T) {
	c := NewClient("")
	if _, err := c.Exec(context.Background(), ExecRequest{}); err == nil {
		t.Fatal("empty socket client must fail closed")
	}
	if err := c.Health(context.Background()); err == nil {
		t.Fatal("empty socket health must fail")
	}
}

func TestConsumeGrantRejectsBadModeAndSymlink(t *testing.T) {
	dir := t.TempDir()
	r := &Runner{cfg: RunnerConfig{GrantsDir: dir}}
	runID := "0123456789abcdef"
	var g Grant
	g.RunID = runID
	g.TaskID = 1
	g.ProxyToken = "x"
	g.ExpiresAt = time.Now().Add(time.Minute).Unix()
	raw, _ := json.Marshal(g)
	path := filepath.Join(dir, runID+".json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := r.consumeGrant(runID); err == nil {
		t.Fatal("grant with 0644 must be rejected")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("invalid grant should be removed")
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.consumeGrant(runID); err != nil {
		t.Fatalf("valid 0600 grant rejected: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("consumed grant should be removed")
	}
	// Symlink to another file must be rejected.
	target := filepath.Join(dir, "other")
	if err := os.WriteFile(target, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if _, err := r.consumeGrant(runID); err == nil {
		t.Fatal("symlink grant must be rejected")
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatal("symlink target should not be removed")
	}
}

func TestPrepareWorkDirDoesNotFollowSymlink(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "task")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(base, "outside-secret")
	if err := os.WriteFile(target, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o644); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(root, "script.sh")
	if err := os.WriteFile(inside, []byte("#!/bin/sh\n"), 0o744); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "evil-link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := prepareWorkDir(root, os.Getgid()); err != nil {
		t.Fatalf("prepareWorkDir: %v", err)
	}
	// Target of the symlink outside the workspace must keep its mode.
	ti, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if ti.Mode().Perm() != 0o644 {
		t.Fatalf("symlink target mode changed to %o", ti.Mode().Perm())
	}
	// Symlink remains a symlink.
	li, err := os.Lstat(link)
	if err != nil || li.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink was followed/replaced: %v %v", li, err)
	}
	// Regular file gets group rw (plus preserved execute) and no other bits.
	fi, err := os.Stat(inside)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o770 {
		t.Fatalf("inside script mode = %o, want 770", fi.Mode().Perm())
	}
	// Isolation root is 0770 + setgid.
	ri, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	if ri.Mode().Perm() != 0o770 || ri.Mode()&os.ModeSetgid == 0 {
		t.Fatalf("root dir mode = %v, want 0770+setgid", ri.Mode())
	}
}

func TestSandboxGrantTTLAndTimeoutBoundsAligned(t *testing.T) {
	if maxCommandTimeout < 7200*time.Second {
		t.Fatalf("maxCommandTimeout=%v must cover 7200s toolchain/sandbox ceiling", maxCommandTimeout)
	}
	if maxGrantTTL < 7200*time.Second+60*time.Second {
		t.Fatalf("maxGrantTTL=%v must cover max sandbox timeout +60s", maxGrantTTL)
	}
	if got := toolForwarderCallTimeout("/api/toolchain/exec"); got < 7200*time.Second {
		t.Fatalf("toolchain forwarder timeout=%v must cover 7200s profile ceiling", got)
	}
	if got := toolForwarderCallTimeout("/api/toolchain/authorize"); got >= 10*time.Minute {
		t.Fatalf("non-exec toolchain forwarder timeout unexpectedly long: %v", got)
	}
	dir := t.TempDir()
	r := &Runner{cfg: RunnerConfig{GrantsDir: dir}}
	write := func(runID string, expires time.Time) error {
		g := Grant{RunID: runID, TaskID: 7, ProxyToken: "x", ExpiresAt: expires.Unix()}
		raw, _ := json.Marshal(g)
		return os.WriteFile(filepath.Join(dir, runID+".json"), raw, 0o600)
	}
	// 7200s timeout + 60s TTL buffer is accepted (previously rejected >3600).
	runID := "abcdef0123456789"
	if err := write(runID, time.Now().Add(7200*time.Second+60*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.consumeGrant(runID); err != nil {
		t.Fatalf("grant with 7260s TTL rejected: %v", err)
	}
	// Beyond maxGrantTTL is still fail-closed.
	runID2 := "abcdef012345678a"
	if err := write(runID2, time.Now().Add(maxGrantTTL+2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.consumeGrant(runID2); err == nil {
		t.Fatal("grant beyond maxGrantTTL must be rejected")
	}
}
