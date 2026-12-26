package server

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// webSearchProxy is the controlled local egress guard for the web_search tool
// (P11). Agent/search calls can only reach the configured search backend host
// (DuckDuckGo endpoint, Brave, Tavily or the active DeepSeek-compatible base
// host) through this authenticated loopback proxy; credentials are injected
// server-side by norma and never enter the proxy URL. An optional operator
// web_search_proxy is chained as the upstream proxy.
type webSearchProxy struct {
	ln     net.Listener
	srv    *http.Server
	token  string
	server *Server
}

func newWebSearchProxy(s *Server) (*webSearchProxy, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &webSearchProxy{ln: ln, token: hex.EncodeToString(buf), server: s}
	p.srv = &http.Server{
		Handler:           http.HandlerFunc(p.handle),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		if err := p.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			log.Printf("[web-search-proxy] serve: %v", err)
		}
	}()
	return p, nil
}

func (p *webSearchProxy) ProxyURL() string {
	u := &url.URL{Scheme: "http", User: url.UserPassword("artex-search", p.token), Host: p.ln.Addr().String()}
	return u.String()
}

func (p *webSearchProxy) Close() {
	if p == nil {
		return
	}
	if p.srv != nil {
		_ = p.srv.Close()
	}
	if p.ln != nil {
		_ = p.ln.Close()
	}
}

func (p *webSearchProxy) allowedHosts() []string {
	if p == nil || p.server == nil || p.server.m == nil {
		return nil
	}
	_, backend, _, _, _ := p.server.m.WebSearch()
	var out []string
	switch backend {
	case "", "ddgs":
		out = []string{"html.duckduckgo.com", "duckduckgo.com"}
	case "brave-free":
		out = []string{"api.search.brave.com"}
	case "tavily":
		out = []string{"api.tavily.com"}
	case deepSeekWebSearchBackend:
		base, _, _ := p.server.m.deepSeekSearchCreds()
		if u, err := url.Parse(strings.TrimSpace(base)); err == nil {
			if h := strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")); h != "" {
				out = append(out, h)
			}
		}
	}
	return out
}

func (p *webSearchProxy) hostAllowed(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return false
	}
	for _, a := range p.allowedHosts() {
		a = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(a), "."))
		if a != "" && host == a {
			return true
		}
	}
	return false
}

// connectPortAllowed restricts CONNECT tunnels to the backend's expected TLS
// port (443 by default; for a custom DeepSeek base URL, its explicit port).
func (p *webSearchProxy) connectPortAllowed(host, port string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	port = strings.TrimSpace(port)
	if port == "" {
		port = "443"
	}
	backend := ""
	if p != nil && p.server != nil && p.server.m != nil {
		_, backend, _, _, _ = p.server.m.WebSearch()
	}
	if backend == deepSeekWebSearchBackend && p.server != nil && p.server.m != nil {
		base, _, _ := p.server.m.deepSeekSearchCreds()
		if u, err := url.Parse(strings.TrimSpace(base)); err == nil && strings.EqualFold(u.Hostname(), host) {
			if up := u.Port(); up != "" {
				return port == up
			}
			if strings.EqualFold(u.Scheme, "http") {
				return port == "80"
			}
			return port == "443"
		}
	}
	return port == "443"
}

func (p *webSearchProxy) authenticated(r *http.Request) bool {
	h := strings.TrimSpace(r.Header.Get("Proxy-Authorization"))
	parts := strings.Fields(h)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Basic") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok || user != "artex-search" || len(pass) != len(p.token) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(pass), []byte(p.token)) == 1
}

func (p *webSearchProxy) upstreamProxy() *url.URL {
	if p == nil || p.server == nil || p.server.m == nil {
		return nil
	}
	_, _, _, _, raw := p.server.m.WebSearch()
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil
	}
	return u
}

func (p *webSearchProxy) dialTarget(ctx context.Context, network, addr string) (net.Conn, error) {
	up := p.upstreamProxy()
	if up == nil {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	host := up.Hostname()
	port := up.Port()
	if port == "" {
		if strings.EqualFold(up.Scheme, "https") {
			port = "443"
		} else {
			port = "1080"
		}
	}
	upAddr := net.JoinHostPort(host, port)
	switch strings.ToLower(up.Scheme) {
	case "socks5", "socks5h":
		var auth *proxy.Auth
		if up.User != nil {
			pw, _ := up.User.Password()
			auth = &proxy.Auth{User: up.User.Username(), Password: pw}
		}
		d, err := proxy.SOCKS5("tcp", upAddr, auth, proxy.Direct)
		if err != nil {
			return nil, err
		}
		return d.Dial(network, addr)
	case "http", "https":
		var d net.Dialer
		raw, err := d.DialContext(ctx, "tcp", upAddr)
		if err != nil {
			return nil, err
		}
		conn := raw
		if strings.EqualFold(up.Scheme, "https") {
			tc := tls.Client(raw, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
			if err := tc.HandshakeContext(ctx); err != nil {
				_ = raw.Close()
				return nil, err
			}
			conn = tc
		}
		// Chain through the operator HTTP proxy with CONNECT.
		var req strings.Builder
		fmt.Fprintf(&req, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", addr, addr)
		if up.User != nil {
			pw, _ := up.User.Password()
			cred := base64.StdEncoding.EncodeToString([]byte(up.User.Username() + ":" + pw))
			fmt.Fprintf(&req, "Proxy-Authorization: Basic %s\r\n", cred)
		}
		req.WriteString("\r\n")
		if _, err := io.WriteString(conn, req.String()); err != nil {
			_ = conn.Close()
			return nil, err
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = conn.Close()
			return nil, fmt.Errorf("upstream search proxy CONNECT status %d", resp.StatusCode)
		}
		if br.Buffered() > 0 {
			return &bufferedConn{Conn: conn, r: br}, nil
		}
		return conn, nil
	default:
		return nil, fmt.Errorf("unsupported web_search_proxy scheme %q", up.Scheme)
	}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if c.r != nil {
		if c.r.Buffered() > 0 {
			return c.r.Read(p)
		}
		c.r = nil
	}
	return c.Conn.Read(p)
}

func (p *webSearchProxy) handle(w http.ResponseWriter, r *http.Request) {
	if !p.authenticated(r) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="artex-web-search"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	if r.Method == http.MethodConnect {
		host, port, err := net.SplitHostPort(r.Host)
		if err != nil {
			host, port = r.Host, "443"
		}
		if !p.hostAllowed(host) || !p.connectPortAllowed(host, port) {
			http.Error(w, "web_search backend host/port not allowed", http.StatusForbidden)
			return
		}
		up, err := p.dialTarget(r.Context(), "tcp", r.Host)
		if err != nil {
			http.Error(w, "search backend unavailable", http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = up.Close()
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		cl, rw, err := hj.Hijack()
		if err != nil {
			_ = up.Close()
			return
		}
		_, _ = io.WriteString(cl, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if rw != nil && rw.Reader.Buffered() > 0 {
			// Any bytes already buffered from the client belong to the tunnel.
			_, _ = io.CopyN(up, rw.Reader, int64(rw.Reader.Buffered()))
		}
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(up, cl); closeConnWrite(up); done <- struct{}{} }()
		go func() { _, _ = io.Copy(cl, up); closeConnWrite(cl); done <- struct{}{} }()
		<-done
		_ = up.Close()
		_ = cl.Close()
		return
	}
	// Plain HTTP forwarding request (absolute URI).
	if r.URL == nil || r.URL.Host == "" {
		http.Error(w, "absolute URI required", http.StatusBadRequest)
		return
	}
	if !p.hostAllowed(r.URL.Hostname()) {
		http.Error(w, "web_search backend host not allowed", http.StatusForbidden)
		return
	}
	body := io.LimitReader(r.Body, 4<<20)
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), body)
	if err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	for k, vals := range r.Header {
		lk := strings.ToLower(k)
		if lk == "proxy-authorization" || lk == "proxy-connection" || lk == "connection" || lk == "keep-alive" {
			continue
		}
		for _, v := range vals {
			outReq.Header.Add(k, v)
		}
	}
	tr := &http.Transport{
		DialContext:           p.dialTarget,
		ForceAttemptHTTP2:     false,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 25 * time.Second,
	}
	if up := p.upstreamProxy(); up != nil && (strings.EqualFold(up.Scheme, "http") || strings.EqualFold(up.Scheme, "https")) {
		tr.Proxy = http.ProxyURL(up)
		tr.DialContext = (&net.Dialer{}).DialContext
	}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "search backend request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		lk := strings.ToLower(k)
		if lk == "connection" || lk == "transfer-encoding" || lk == "keep-alive" || lk == "proxy-authenticate" {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 8<<20))
}

func closeConnWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}
