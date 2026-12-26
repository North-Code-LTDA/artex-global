package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// proxyForwarder is the per-run loopback HTTP proxy inside the sandbox. It
// accepts unauthenticated loopback requests from the run's unique UID and
// injects the broker credential while relaying to the ARTEX egress proxy over
// the 0600 Unix socket. The credential never enters the child environment.
type proxyForwarder struct {
	ln         net.Listener
	srv        *http.Server
	egress     string
	authHeader string

	connMu sync.Mutex
	conns  map[net.Conn]struct{}
}

func newProxyForwarder(egressSocket, token string) (*proxyForwarder, error) {
	if strings.TrimSpace(egressSocket) == "" || strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("sandbox: proxy forwarder requires egress socket and token")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	f := &proxyForwarder{
		ln:         ln,
		egress:     egressSocket,
		authHeader: "Basic " + base64.StdEncoding.EncodeToString([]byte("task:"+token)),
		conns:      map[net.Conn]struct{}{},
	}
	f.srv = &http.Server{
		Handler:           http.HandlerFunc(f.handle),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	go func() {
		_ = f.srv.Serve(ln)
	}()
	return f, nil
}

func (f *proxyForwarder) Port() int {
	return f.ln.Addr().(*net.TCPAddr).Port
}

func (f *proxyForwarder) track(c net.Conn) {
	if c == nil {
		return
	}
	f.connMu.Lock()
	f.conns[c] = struct{}{}
	f.connMu.Unlock()
}

func (f *proxyForwarder) untrack(c net.Conn) {
	if c == nil {
		return
	}
	f.connMu.Lock()
	delete(f.conns, c)
	f.connMu.Unlock()
}

func (f *proxyForwarder) Close() {
	if f == nil {
		return
	}
	_ = f.srv.Close()
	f.connMu.Lock()
	for c := range f.conns {
		_ = c.Close()
	}
	f.conns = map[net.Conn]struct{}{}
	f.connMu.Unlock()
}

func (f *proxyForwarder) dialEgress(ctx context.Context) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second}
	return d.DialContext(ctx, "unix", f.egress)
}

func (f *proxyForwarder) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		f.handleConnect(w, r)
		return
	}
	f.handleHTTP(w, r)
}

func (f *proxyForwarder) handleConnect(w http.ResponseWriter, r *http.Request) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "proxy hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, clientBuf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()
	f.track(clientConn)
	defer f.untrack(clientConn)
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	up, err := f.dialEgress(ctx)
	if err != nil {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	defer up.Close()
	f.track(up)
	defer f.untrack(up)
	target := strings.TrimSpace(r.Host)
	if target == "" {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return
	}
	_, _ = fmt.Fprintf(up, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", target, target, f.authHeader)
	br := bufio.NewReader(up)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	if resp.StatusCode != http.StatusOK {
		// Relay the policy denial (403/407) without leaking anything from the
		// broker credential header.
		_ = resp.Write(clientConn)
		return
	}
	_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	// Forward any bytes the client sent early (already buffered by Hijack).
	if clientBuf != nil {
		if n := clientBuf.Reader.Buffered(); n > 0 {
			if b, _ := clientBuf.Reader.Peek(n); len(b) > 0 {
				_, _ = up.Write(b)
				_, _ = clientBuf.Reader.Discard(len(b))
			}
		}
	}
	// Any bytes already buffered by ReadResponse must be forwarded first.
	if n := br.Buffered(); n > 0 {
		if b, _ := br.Peek(n); len(b) > 0 {
			_, _ = clientConn.Write(b)
			_, _ = br.Discard(len(b))
		}
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(up, clientConn)
		if cw, ok := up.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, up)
		if cw, ok := clientConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

func (f *proxyForwarder) handleHTTP(w http.ResponseWriter, r *http.Request) {
	target := new(url.URL)
	*target = *r.URL
	if !target.IsAbs() {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		target.Scheme = scheme
		target.Host = r.Host
	}
	if (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" {
		http.Error(w, "invalid proxy request target", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()
	up, err := f.dialEgress(ctx)
	if err != nil {
		http.Error(w, "proxy upstream unavailable", http.StatusBadGateway)
		return
	}
	defer up.Close()
	f.track(up)
	defer f.untrack(up)
	out := r.Clone(ctx)
	out.RequestURI = ""
	out.URL = target
	if out.Host == "" {
		out.Host = r.Host
	}
	out.Header = r.Header.Clone()
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("Proxy-Connection")
	out.Header.Set("Proxy-Authorization", f.authHeader)
	out.Close = true
	if err := out.WriteProxy(up); err != nil {
		http.Error(w, "proxy request failed", http.StatusBadGateway)
		return
	}
	br := bufio.NewReader(up)
	resp, err := http.ReadResponse(br, out)
	if err != nil {
		http.Error(w, "proxy response failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		switch strings.ToLower(k) {
		case "connection", "proxy-connection", "keep-alive", "proxy-authenticate",
			"proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade":
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, maxOutputBytes))
}

// toolAPIForwarder is the per-run loopback facade for the toolchain wrapper.
// Only /api/toolchain/authorize and /api/toolchain/ingest are forwarded, with
// the per-run wrapper token injected by the runner (never exposed to the
// child's env or argv).
type toolAPIForwarder struct {
	ln      net.Listener
	srv     *http.Server
	apiBase string
	token   string
	client  *http.Client
}

func newToolAPIForwarder(apiBase, token string) (*toolAPIForwarder, error) {
	if strings.TrimSpace(apiBase) == "" || strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("sandbox: tool API forwarder requires base URL and token")
	}
	u, err := url.Parse(apiBase)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return nil, fmt.Errorf("sandbox: invalid artex API base URL")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	f := &toolAPIForwarder{
		ln:      ln,
		apiBase: strings.TrimRight(apiBase, "/"),
		token:   token,
		client: &http.Client{
			// Per-request contexts bound the call; /api/toolchain/exec can run up
			// to the profile toolchain timeout (sanity max 7200s), so do not cap
			// at 60s here.
			Timeout: 0,
			Transport: &http.Transport{
				Proxy:               nil, // internal broker call; never inherit proxy env
				DisableKeepAlives:   true,
				TLSHandshakeTimeout: 10 * time.Second,
			},
		},
	}
	f.srv = &http.Server{
		Handler:           http.HandlerFunc(f.handle),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	go func() {
		_ = f.srv.Serve(ln)
	}()
	return f, nil
}

func (f *toolAPIForwarder) Port() int {
	return f.ln.Addr().(*net.TCPAddr).Port
}

func (f *toolAPIForwarder) Close() {
	if f == nil {
		return
	}
	_ = f.srv.Close()
}

func toolForwarderCallTimeout(path string) time.Duration {
	if path == "/api/toolchain/exec" {
		return maxToolchainCallTimeout
	}
	return maxToolchainOtherTimeout
}

func (f *toolAPIForwarder) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	switch r.URL.Path {
	case "/api/toolchain/authorize", "/api/toolchain/exec", "/api/toolchain/ingest":
	default:
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	callTimeout := toolForwarderCallTimeout(r.URL.Path)
	ctx, cancel := context.WithTimeout(r.Context(), callTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.apiBase+r.URL.Path, bytes.NewReader(body))
	if err != nil {
		http.Error(w, "bad broker request", http.StatusBadGateway)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-ARTEX-Tool-Token", f.token)
	resp, err := f.client.Do(req)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "artex tool API unavailable"})
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		if strings.EqualFold(k, "Content-Type") || strings.EqualFold(k, "Cache-Control") {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 16<<20))
}
