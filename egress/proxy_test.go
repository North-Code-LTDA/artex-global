package egress

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testProxyCA(t *testing.T, p *Proxy) *x509.CertPool {
	t.Helper()
	pemBytes, err := os.ReadFile(p.CAFile())
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		t.Fatal("failed to load proxy CA")
	}
	return pool
}

func testProxyClient(t *testing.T, p *Proxy, taskID int64, pool *x509.CertPool) *http.Client {
	t.Helper()
	rawURL, err := p.TaskProxyURL(taskID)
	if err != nil {
		t.Fatal(err)
	}
	pu, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(pu),
			TLSClientConfig:   &tls.Config{RootCAs: pool},
			DisableKeepAlives: true,
		},
	}
}

func makeServerCert(t *testing.T, dnsName string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	tlsCert, err := tls.X509KeyPair(pemBytes, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return tlsCert, pool
}

func startTLSUpstream(t *testing.T, handler http.Handler, dnsName string) (string, *x509.CertPool) {
	t.Helper()
	cert, pool := makeServerCert(t, dnsName)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}})
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(tlsLn) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String(), pool
}

func TestProxyHTTPPinnedForwardingAndRecord(t *testing.T) {
	var gotHeader http.Header
	var gotHost string
	var hdrMu sync.Mutex
	var upstreamHits atomic.Int32
	var gotRecorded atomic.Value
	var recordMu sync.Mutex
	var recorded []ProxyExchange
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		hdrMu.Lock()
		gotHeader = r.Header.Clone()
		gotHost = r.Host
		hdrMu.Unlock()
		if r.URL.Path == "/head" {
			w.Header().Set("Content-Length", "42")
			w.WriteHeader(http.StatusOK)
			return
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Upstream", "yes")
		_, _ = w.Write([]byte(r.Method + ":" + r.URL.Path + ":" + string(body)))
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)
	port := upURL.Port()
	pinned := net.ParseIP("127.0.0.1")
	var calls atomic.Int32
	auth := func(_ context.Context, taskID int64, target *url.URL, method string, redirect bool) (ProxyDecision, error) {
		calls.Add(1)
		if target.Hostname() != "pinned.invalid" && target.Hostname() != "allowed.invalid" {
			return ProxyDecision{Reason: "denied host"}, nil
		}
		return ProxyDecision{Allowed: true, PinnedIP: pinned}, nil
	}
	p, err := NewProxy(ProxyConfig{
		CAFile:     filepath.Join(t.TempDir(), "ca.pem"),
		Authorizer: auth,
		OnExchange: func(ex ProxyExchange) {
			recordMu.Lock()
			recorded = append(recorded, ex)
			recordMu.Unlock()
			gotRecorded.Store(true)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	pool := testProxyCA(t, p)
	client := testProxyClient(t, p, 7, pool)
	req, _ := http.NewRequest("POST", "http://pinned.invalid:"+port+"/api/test?x=1", strings.NewReader("payload-123"))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("proxied HTTP request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "POST:/api/test:payload-123" {
		t.Fatalf("unexpected proxied response: %d %q", resp.StatusCode, body)
	}
	if resp.Header.Get("X-Upstream") != "yes" {
		t.Fatalf("upstream header not forwarded: %v", resp.Header)
	}
	hdrMu.Lock()
	upHeader := gotHeader.Clone()
	upHost := gotHost
	hdrMu.Unlock()
	if upHeader.Get("Proxy-Authorization") != "" {
		t.Fatalf("proxy credentials leaked to upstream: %v", upHeader)
	}
	if upHost != "pinned.invalid:"+port {
		t.Fatalf("upstream Host = %q", upHost)
	}
	recordMu.Lock()
	if len(recorded) != 1 || recorded[0].RequestBody == nil || string(recorded[0].RequestBody) != "payload-123" ||
		string(recorded[0].ResponseBody) != "POST:/api/test:payload-123" {
		t.Fatalf("exchange not recorded correctly: %+v", recorded)
	}
	if recorded[0].Request.Header.Get("Proxy-Authorization") != "" {
		t.Fatal("recorded request contains proxy credentials")
	}
	recordMu.Unlock()
	if calls.Load() == 0 {
		t.Fatal("authorizer was not called")
	}

	// HEAD preserves the upstream Content-Length instead of reporting 0.
	headReq, _ := http.NewRequest("HEAD", "http://pinned.invalid:"+port+"/head", nil)
	headResp, err := client.Do(headReq)
	if err != nil {
		t.Fatalf("HEAD request failed: %v", err)
	}
	headResp.Body.Close()
	if headResp.StatusCode != 200 || headResp.Header.Get("Content-Length") != "42" {
		t.Fatalf("HEAD response status=%d Content-Length=%q", headResp.StatusCode, headResp.Header.Get("Content-Length"))
	}
	// Host header mismatch is rejected even for an allowed target, before the
	// upstream is reached.
	hitsBeforeMismatch := upstreamHits.Load()
	mismatchReq, _ := http.NewRequest("GET", "http://pinned.invalid:"+port+"/api/test", nil)
	mismatchReq.Host = "fronted.invalid"
	mismatchResp, err := client.Do(mismatchReq)
	if err != nil {
		t.Fatalf("host mismatch request error: %v", err)
	}
	mismatchResp.Body.Close()
	if mismatchResp.StatusCode != http.StatusForbidden {
		t.Fatalf("host mismatch status = %d, want 403", mismatchResp.StatusCode)
	}
	if upstreamHits.Load() != hitsBeforeMismatch {
		t.Fatal("host mismatch request reached upstream")
	}
	// Denied host gets an HTTP 403 response (not a proxy error).
	_ = gotRecorded
	req2, _ := http.NewRequest("GET", "http://denied.invalid:"+port+"/", nil)
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("denied request returned transport error (fallback risk): %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("denied host status = %d, want 403", resp2.StatusCode)
	}
}

func TestProxyHTTPSPinRedirectsAndDeniedCONNECT(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstreamAddr, upstreamPool := startTLSUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		switch r.URL.Path {
		case "/secure":
			_, _ = w.Write([]byte("secure-ok:" + r.Host))
		case "/redir-out":
			http.Redirect(w, r, "http://evil.invalid/steal", http.StatusFound)
		case "/redir-in":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/final":
			_, _ = w.Write([]byte("final-ok"))
		default:
			http.NotFound(w, r)
		}
	}), "pinned.example")
	_, port, _ := net.SplitHostPort(upstreamAddr)
	pinned := net.ParseIP("127.0.0.1")
	var redirectChecks atomic.Int32
	auth := func(_ context.Context, taskID int64, target *url.URL, method string, redirect bool) (ProxyDecision, error) {
		if redirect {
			redirectChecks.Add(1)
		}
		host := target.Hostname()
		if host == "denied.invalid" || host == "evil.invalid" {
			return ProxyDecision{Reason: "out of scope " + host}, nil
		}
		if host != "pinned.example" {
			return ProxyDecision{Reason: "unexpected host " + host}, nil
		}
		return ProxyDecision{Allowed: true, PinnedIP: pinned}, nil
	}
	p, err := NewProxy(ProxyConfig{
		CAFile:            filepath.Join(t.TempDir(), "ca.pem"),
		Authorizer:        auth,
		UpstreamTLSConfig: &tls.Config{RootCAs: upstreamPool},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	pool := testProxyCA(t, p)
	client := testProxyClient(t, p, 9, pool)

	// HTTPS through CONNECT is MITM'd, pinned and validated.
	resp, err := client.Get("https://pinned.example:" + port + "/secure")
	if err != nil {
		t.Fatalf("HTTPS pinned request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "secure-ok:pinned.example:"+port {
		t.Fatalf("HTTPS response = %d %q", resp.StatusCode, body)
	}

	// Host header mismatch inside the CONNECT tunnel is rejected (prevents vhost
	// domain-fronting to an out-of-scope host behind an allowed IP).
	hitsBeforeMismatch := upstreamCalls.Load()
	mismatchReq, _ := http.NewRequest("GET", "https://pinned.example:"+port+"/secure", nil)
	mismatchReq.Host = "evil.invalid"
	mismatchResp, err := client.Do(mismatchReq)
	if err != nil {
		t.Fatalf("HTTPS host mismatch request error: %v", err)
	}
	mismatchResp.Body.Close()
	if mismatchResp.StatusCode != http.StatusForbidden {
		t.Fatalf("HTTPS host mismatch status = %d, want 403", mismatchResp.StatusCode)
	}
	if upstreamCalls.Load() != hitsBeforeMismatch {
		t.Fatal("HTTPS host mismatch reached upstream")
	}

	// Denied HTTPS target must yield an HTTP 403 through our MITM rather than a
	// CONNECT/proxy error (which would let clients with direct-retry fallbacks
	// bypass the guard).
	resp, err = client.Get("https://denied.invalid/secret")
	if err != nil {
		t.Fatalf("denied HTTPS returned transport error (fallback bypass risk): %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("denied HTTPS status = %d, want 403", resp.StatusCode)
	}

	// Redirect to an out-of-scope host is blocked before relaying 3xx.
	before := upstreamCalls.Load()
	resp, err = client.Get("https://pinned.example:" + port + "/redir-out")
	if err != nil {
		t.Fatalf("redirect-block request transport error: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "redirect blocked") {
		t.Fatalf("out-of-scope redirect status/body = %d %q", resp.StatusCode, body)
	}
	if upstreamCalls.Load() != before+1 {
		t.Fatalf("unexpected upstream calls around blocked redirect")
	}
	if redirectChecks.Load() == 0 {
		t.Fatal("redirect authorizer not invoked")
	}

	// Same-host redirect is allowed and followed.
	resp, err = client.Get("https://pinned.example:" + port + "/redir-in")
	if err != nil {
		t.Fatalf("allowed redirect failed: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "final-ok" {
		t.Fatalf("allowed redirect result = %d %q", resp.StatusCode, body)
	}
}

func TestProxyAuthentication(t *testing.T) {
	auth := func(context.Context, int64, *url.URL, string, bool) (ProxyDecision, error) {
		return ProxyDecision{Allowed: true, PinnedIP: net.ParseIP("127.0.0.1")}, nil
	}
	p, err := NewProxy(ProxyConfig{CAFile: filepath.Join(t.TempDir(), "ca.pem"), Authorizer: auth})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	pu, _ := url.Parse("http://" + p.Addr())
	noAuth := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	resp, err := noAuth.Get("http://pinned.invalid/")
	if err != nil {
		t.Fatalf("no-auth proxy request error: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("no-auth status = %d, want 407", resp.StatusCode)
	}
	if _, err := p.TaskProxyURL(0); err == nil {
		t.Fatal("invalid task id accepted")
	}
	u1, _ := p.TaskProxyURL(1)
	u2, _ := p.TaskProxyURL(2)
	if u1 == u2 {
		t.Fatal("tasks share proxy credentials")
	}
}

func TestProxyCurlEnvHTTPS(t *testing.T) {
	curlPath, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("curl not installed")
	}
	upstreamAddr, upstreamPool := startTLSUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("curl-ok:" + r.Host))
	}), "curl-pinned.example")
	_, port, _ := net.SplitHostPort(upstreamAddr)
	auth := func(_ context.Context, _ int64, target *url.URL, method string, redirect bool) (ProxyDecision, error) {
		if target.Hostname() != "curl-pinned.example" {
			return ProxyDecision{Reason: "denied " + target.Hostname()}, nil
		}
		return ProxyDecision{Allowed: true, PinnedIP: net.ParseIP("127.0.0.1")}, nil
	}
	p, err := NewProxy(ProxyConfig{
		CAFile:            filepath.Join(t.TempDir(), "ca.pem"),
		Authorizer:        auth,
		UpstreamTLSConfig: &tls.Config{RootCAs: upstreamPool},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	proxyURL, err := p.TaskProxyURL(5)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(context.Background(), curlPath, "-fsS", "-m", "8", "https://curl-pinned.example:"+port+"/env")
	cmd.Env = append(os.Environ(),
		"HTTP_PROXY="+proxyURL, "HTTPS_PROXY="+proxyURL, "ALL_PROXY="+proxyURL,
		"http_proxy="+proxyURL, "https_proxy="+proxyURL, "all_proxy="+proxyURL,
		"NO_PROXY=", "no_proxy=",
		"CURL_CA_BUNDLE="+p.CAFile(), "SSL_CERT_FILE="+p.CAFile(),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("curl through proxy failed: %v output=%s", err, out)
	}
	if strings.TrimSpace(string(out)) != "curl-ok:curl-pinned.example:"+port {
		t.Fatalf("curl output = %q", out)
	}
}

func TestProxyLeafRotationCAPermissionsAndForget(t *testing.T) {
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	p, err := NewProxy(ProxyConfig{
		CAFile: caFile,
		Authorizer: func(context.Context, int64, *url.URL, string, bool) (ProxyDecision, error) {
			return ProxyDecision{Allowed: true, PinnedIP: net.ParseIP("127.0.0.1")}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	info, err := os.Stat(caFile)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("CA permissions = %o, want 600", perm)
	}
	base := time.Now()
	p.now = func() time.Time { return base }
	c1, err := p.leafFor("rotate.example")
	if err != nil {
		t.Fatal(err)
	}
	p.now = func() time.Time { return base.Add(25 * time.Hour) }
	c2, err := p.leafFor("rotate.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(c1.Certificate) == 0 || len(c2.Certificate) == 0 || bytes.Equal(c1.Certificate[0], c2.Certificate[0]) {
		t.Fatal("leaf certificate was not rotated after expiry window")
	}
	// ForgetTask invalidates the old proxy token.
	rawURL, err := p.TaskProxyURL(42)
	if err != nil {
		t.Fatal(err)
	}
	p.ForgetTask(42)
	pu, _ := url.Parse(rawURL)
	req := httptest.NewRequest("GET", "http://example.com/", nil)
	req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("task:"+mustPassword(t, pu))))
	if _, ok := p.authenticate(req); ok {
		t.Fatal("forgotten task token still authenticated")
	}
	// A symlink at the CA path must be rejected.
	dir := t.TempDir()
	target := filepath.Join(dir, "real.pem")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "ca.pem")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := NewProxy(ProxyConfig{CAFile: link, Authorizer: func(context.Context, int64, *url.URL, string, bool) (ProxyDecision, error) {
		return ProxyDecision{Allowed: true, PinnedIP: net.ParseIP("127.0.0.1")}, nil
	}}); err == nil {
		t.Fatal("NewProxy accepted symlink CA path")
	}
}

func mustPassword(t *testing.T, u *url.URL) string {
	t.Helper()
	if u == nil || u.User == nil {
		t.Fatal("proxy URL missing userinfo")
	}
	pw, _ := u.User.Password()
	if pw == "" {
		t.Fatal("proxy URL missing token")
	}
	return pw
}

func TestProxyRedirectValidationVariants(t *testing.T) {
	var seen []string
	p := &Proxy{authorizer: func(_ context.Context, _ int64, target *url.URL, method string, redirect bool) (ProxyDecision, error) {
		seen = append(seen, target.String()+"|"+method+"|"+fmt.Sprint(redirect))
		if target.Hostname() == "evil.example" || target.Hostname() == "user.example" {
			return ProxyDecision{Reason: "out of scope"}, nil
		}
		return ProxyDecision{Allowed: true}, nil
	}}
	base, _ := url.Parse("https://pinned.example/start")
	for _, tc := range []struct {
		name   string
		status int
		method string
		hdr    http.Header
		block  bool
	}{
		{"301 GET", 301, "POST", http.Header{"Location": {"/next"}}, false},
		{"302 GET", 302, "POST", http.Header{"Location": {"/next"}}, false},
		{"303 GET", 303, "POST", http.Header{"Location": {"/next"}}, false},
		{"307 keeps POST", 307, "POST", http.Header{"Location": {"/next"}}, false},
		{"308 keeps POST", 308, "POST", http.Header{"Location": {"/next"}}, false},
		{"relative ok", 302, "GET", http.Header{"Location": {"../next"}}, false},
		{"protocol-relative allowed host", 302, "GET", http.Header{"Location": {"//pinned.example/next"}}, false},
		{"protocol-relative evil", 302, "GET", http.Header{"Location": {"//evil.example/next"}}, true},
		{"absolute evil", 302, "GET", http.Header{"Location": {"https://evil.example/next"}}, true},
		{"userinfo", 302, "GET", http.Header{"Location": {"https://u:p@user.example/next"}}, true},
		{"multiple location", 302, "GET", http.Header{"Location": {"/a", "https://evil.example/b"}}, true},
		{"backslash", 302, "GET", http.Header{"Location": {"/\\evil"}}, true},
		{"control char", 302, "GET", http.Header{"Location": {"/a\nb"}}, true},
		{"non-http scheme", 302, "GET", http.Header{"Location": {"file:///etc/passwd"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen = nil
			resp := &http.Response{StatusCode: tc.status, Header: tc.hdr}
			got := p.validateRedirect(context.Background(), 1, base, tc.method, resp)
			if tc.block && got == "" {
				t.Fatalf("redirect should be blocked")
			}
			if !tc.block && got != "" {
				t.Fatalf("redirect should be allowed, got %q", got)
			}
			if len(seen) > 0 {
				wantMethod := tc.method
				if tc.status == 301 || tc.status == 302 || tc.status == 303 {
					wantMethod = "GET"
				}
				if !strings.HasSuffix(seen[0], "|"+wantMethod+"|true") {
					t.Fatalf("authorizer call = %q, want method %s redirect=true", seen[0], wantMethod)
				}
			}
		})
	}
}

func TestProxyIssueTokenTTLRevokeForgetAndUnixSocket(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "egress-proxy.sock")
	p, err := NewProxy(ProxyConfig{
		CAFile:     filepath.Join(dir, "ca.pem"),
		UnixSocket: sock,
		Authorizer: func(context.Context, int64, *url.URL, string, bool) (ProxyDecision, error) {
			return ProxyDecision{Allowed: false, Reason: "test deny"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	info, err := os.Lstat(sock)
	if err != nil || info.Mode().Perm() != 0o600 || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("unix socket mode/type wrong: %v err=%v", info, err)
	}
	base := time.Now()
	p.now = func() time.Time { return base }
	authReq := func(token string) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("task:"+token)))
		return req
	}
	tok, err := p.IssueToken(9, 30*time.Second)
	if err != nil || tok == "" {
		t.Fatalf("IssueToken: %q %v", tok, err)
	}
	if id, ok := p.authenticate(authReq(tok)); !ok || id != 9 {
		t.Fatalf("valid ephemeral token rejected: id=%d ok=%v", id, ok)
	}
	// Expiry.
	p.now = func() time.Time { return base.Add(31 * time.Second) }
	if _, ok := p.authenticate(authReq(tok)); ok {
		t.Fatal("expired token still authenticated")
	}
	p.now = func() time.Time { return base }
	tok2, _ := p.IssueToken(9, time.Minute)
	p.RevokeToken(tok2)
	if _, ok := p.authenticate(authReq(tok2)); ok {
		t.Fatal("revoked token authenticated")
	}
	tok3, _ := p.IssueToken(9, time.Minute)
	tokOther, _ := p.IssueToken(10, time.Minute)
	p.ForgetTask(9)
	if _, ok := p.authenticate(authReq(tok3)); ok {
		t.Fatal("ForgetTask did not revoke ephemeral grant for task")
	}
	if id, ok := p.authenticate(authReq(tokOther)); !ok || id != 10 {
		t.Fatal("ForgetTask revoked another task's grant")
	}
	// Unix socket listener authenticates like the TCP listener (unauthenticated
	// request gets 407 without requiring an upstream).
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sock)
	}}
	cl := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	req, _ := http.NewRequest(http.MethodGet, "http://example.test/", nil)
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatalf("unix proxy request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("unauthenticated unix proxy status=%d want 407", resp.StatusCode)
	}
	// After Close the socket is removed.
	p.Close()
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Fatalf("unix socket not removed on Close: %v", err)
	}
}
