package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	maxProxyBodyBytes   = 32 << 20
	proxyDialTimeout    = 10 * time.Second
	proxyRequestTimeout = 30 * time.Second
)

// ProxyDecision is the result of authorizing one proxied HTTP request. When
// Allowed is true, PinnedIP is the exact address the proxy must dial (already
// validated against policy); Release frees a max_concurrent lease.
type ProxyDecision struct {
	Allowed  bool
	Reason   string
	PinnedIP net.IP
	Release  func()
}

// ProxyAuthorizer authorizes a target request for a task. When redirect is
// true the call validates a redirect Location target only (no rate lease).
type ProxyAuthorizer func(ctx context.Context, taskID int64, target *url.URL, method string, redirect bool) (ProxyDecision, error)

// ProxyExchange is one completed upstream HTTP exchange passed to OnExchange
// for optional traffic recording (raw target traffic, no proxy credentials).
type ProxyExchange struct {
	Request      *http.Request
	RequestBody  []byte
	Response     *http.Response
	ResponseBody []byte
}

// ProxyConfig configures NewProxy.
type ProxyConfig struct {
	CAFile            string
	Authorizer        ProxyAuthorizer
	OnExchange        func(ProxyExchange)
	UpstreamTLSConfig *tls.Config // optional test hook; verified against system roots by default
}

// Proxy is a dedicated HTTP(S) MITM proxy for guarded task egress. It
// authenticates per-task tokens, validates and pins the exact upstream IP
// (no second DNS lookup), enforces redirect targets before returning 3xx
// responses, and returns HTTP 403 responses for blocked requests so clients
// cannot mistake a policy block for a transient proxy failure.
type Proxy struct {
	ln         net.Listener
	srv        *http.Server
	authorizer ProxyAuthorizer
	onExchange func(ProxyExchange)
	caFile     string
	caCert     *x509.Certificate
	caKey      *ecdsa.PrivateKey
	upstream   *tls.Config

	leafMu sync.Mutex
	leafs  map[string]*tls.Certificate

	tokMu      sync.Mutex
	tokenTasks map[string]int64
	taskTokens map[int64]string

	closeOnce sync.Once
	closed    chan struct{}
	connMu    sync.Mutex
	conns     map[net.Conn]struct{}
}

// NewProxy creates a CA, starts the localhost proxy listener and serves until
// Close.
func NewProxy(cfg ProxyConfig) (*Proxy, error) {
	if cfg.Authorizer == nil {
		return nil, errors.New("egress proxy: authorizer is required")
	}
	if strings.TrimSpace(cfg.CAFile) == "" {
		return nil, errors.New("egress proxy: CAFile is required")
	}
	caCert, caKey, caPEM, err := generateProxyCA()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(cfg.CAFile), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(cfg.CAFile, caPEM, 0o600); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &Proxy{
		ln:         ln,
		authorizer: cfg.Authorizer,
		onExchange: cfg.OnExchange,
		caFile:     cfg.CAFile,
		caCert:     caCert,
		caKey:      caKey,
		upstream:   cfg.UpstreamTLSConfig,
		leafs:      map[string]*tls.Certificate{},
		tokenTasks: map[string]int64{},
		taskTokens: map[int64]string{},
		closed:     make(chan struct{}),
		conns:      map[net.Conn]struct{}{},
	}
	p.srv = &http.Server{
		Handler:           http.HandlerFunc(p.serveHTTP),
		ReadHeaderTimeout: 15 * time.Second,
	}
	go func() {
		if err := p.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			log.Printf("[egress-proxy] serve: %v", err)
		}
	}()
	return p, nil
}

// Addr returns the proxy listen address (127.0.0.1:port).
func (p *Proxy) Addr() string { return p.ln.Addr().String() }

// CAFile returns the PEM CA path clients must trust.
func (p *Proxy) CAFile() string { return p.caFile }

// TaskProxyURL returns an authenticated proxy URL bound to taskID (stable per
// task for the proxy lifetime). Credentials are for the local proxy only.
func (p *Proxy) TaskProxyURL(taskID int64) (string, error) {
	if taskID <= 0 {
		return "", errors.New("egress proxy: invalid task id")
	}
	p.tokMu.Lock()
	defer p.tokMu.Unlock()
	token := p.taskTokens[taskID]
	if token == "" {
		buf := make([]byte, 24)
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		token = hex.EncodeToString(buf)
		p.taskTokens[taskID] = token
		p.tokenTasks[token] = taskID
	}
	u := &url.URL{Scheme: "http", User: url.UserPassword("task", token), Host: p.Addr()}
	return u.String(), nil
}

// ForgetTask evicts a task token (best-effort cleanup when a task is removed).
func (p *Proxy) ForgetTask(taskID int64) {
	p.tokMu.Lock()
	defer p.tokMu.Unlock()
	if token := p.taskTokens[taskID]; token != "" {
		delete(p.taskTokens, taskID)
		delete(p.tokenTasks, token)
	}
}

// Close stops the listener, closes active connections and waits.
func (p *Proxy) Close() {
	p.closeOnce.Do(func() {
		close(p.closed)
		_ = p.srv.Close()
		p.connMu.Lock()
		for c := range p.conns {
			_ = c.Close()
		}
		p.conns = map[net.Conn]struct{}{}
		p.connMu.Unlock()
	})
}

func (p *Proxy) trackConn(c net.Conn) {
	p.connMu.Lock()
	p.conns[c] = struct{}{}
	p.connMu.Unlock()
}

func (p *Proxy) untrackConn(c net.Conn) {
	p.connMu.Lock()
	delete(p.conns, c)
	p.connMu.Unlock()
}

func (p *Proxy) authenticate(r *http.Request) (int64, bool) {
	h := strings.TrimSpace(r.Header.Get("Proxy-Authorization"))
	if h == "" {
		return 0, false
	}
	parts := strings.Fields(h)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Basic") {
		return 0, false
	}
	raw, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return 0, false
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok || user != "task" || pass == "" {
		return 0, false
	}
	p.tokMu.Lock()
	taskID, ok := p.tokenTasks[pass]
	p.tokMu.Unlock()
	if !ok || taskID <= 0 {
		return 0, false
	}
	// Constant-time comparison with the mapped token (defensive; map lookup uses
	// high-entropy random tokens).
	var stored string
	p.tokMu.Lock()
	stored = p.taskTokens[taskID]
	p.tokMu.Unlock()
	if subtle.ConstantTimeCompare([]byte(stored), []byte(pass)) != 1 {
		return 0, false
	}
	return taskID, true
}

func (p *Proxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	taskID, ok := p.authenticate(r)
	if !ok {
		w.Header().Set("Proxy-Authenticate", `Basic realm="artex-egress"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r, taskID)
		return
	}
	p.handleHTTP(w, r, taskID)
}

func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request, taskID int64) {
	target := new(url.URL)
	*target = *r.URL
	if target.Host == "" {
		target.Host = r.Host
	}
	if target.Scheme == "" {
		target.Scheme = "http"
	}
	target.Scheme = strings.ToLower(target.Scheme)
	if (target.Scheme != "http" && target.Scheme != "https") || target.Hostname() == "" {
		writeProxyBlock(w, http.StatusBadRequest, "invalid proxy target")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), proxyRequestTimeout)
	defer cancel()
	dec, err := p.authorizer(ctx, taskID, target, r.Method, false)
	if err != nil {
		log.Printf("[egress-proxy] BLOCK task_id=%d method=%s host=%s reason=authorizer_error", taskID, r.Method, target.Hostname())
		writeProxyBlock(w, http.StatusForbidden, "egress authorizer error")
		return
	}
	if dec.Release != nil {
		defer dec.Release()
	}
	if !dec.Allowed || dec.PinnedIP == nil {
		reason := dec.Reason
		if reason == "" {
			reason = "blocked by campaign egress policy"
		}
		log.Printf("[egress-proxy] BLOCK task_id=%d method=%s host=%s reason=%s", taskID, r.Method, target.Hostname(), reason)
		writeProxyBlock(w, http.StatusForbidden, reason)
		return
	}
	resp, respBody, err := p.roundTrip(ctx, r, target, dec.PinnedIP)
	if err != nil {
		log.Printf("[egress-proxy] upstream error task_id=%d method=%s host=%s: %v", taskID, r.Method, target.Hostname(), err)
		writeProxyBlock(w, http.StatusBadGateway, "upstream request failed")
		return
	}
	if blockedReason := p.validateRedirect(ctx, taskID, target, r.Method, resp); blockedReason != "" {
		log.Printf("[egress-proxy] BLOCK redirect task_id=%d method=%s host=%s reason=%s", taskID, r.Method, target.Hostname(), blockedReason)
		writeProxyBlock(w, http.StatusForbidden, blockedReason)
		return
	}
	p.callOnExchange(r, target, resp, respBody)
	writeResponse(w, resp, respBody)
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request, taskID int64) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	rawConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	p.trackConn(rawConn)
	defer p.untrackConn(rawConn)
	defer rawConn.Close()
	host, port, err := splitConnectTarget(r.Host)
	if err != nil {
		_, _ = rawConn.Write([]byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"))
		return
	}
	_, _ = rawConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	cert, err := p.leafFor(host)
	if err != nil {
		return
	}
	tlsConn := tls.Server(rawConn, &tls.Config{
		Certificates: []tls.Certificate{*cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	})
	hctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := tlsConn.HandshakeContext(hctx); err != nil {
		return
	}
	p.trackConn(tlsConn)
	defer p.untrackConn(tlsConn)
	defer tlsConn.Close()
	_ = tlsConn.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(tlsConn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	req.URL.Scheme = "https"
	req.URL.Host = net.JoinHostPort(host, port)
	if req.Host == "" {
		req.Host = req.URL.Host
	}
	ctx, reqCancel := context.WithTimeout(context.Background(), proxyRequestTimeout)
	defer reqCancel()
	dec, err := p.authorizer(ctx, taskID, req.URL, req.Method, false)
	if err != nil {
		log.Printf("[egress-proxy] BLOCK task_id=%d method=%s host=%s reason=authorizer_error", taskID, req.Method, host)
		writeBlockedConn(tlsConn, "egress authorizer error", "")
		return
	}
	if dec.Release != nil {
		defer dec.Release()
	}
	if !dec.Allowed || dec.PinnedIP == nil {
		reason := dec.Reason
		if reason == "" {
			reason = "blocked by campaign egress policy"
		}
		log.Printf("[egress-proxy] BLOCK task_id=%d method=%s host=%s reason=%s", taskID, req.Method, host, reason)
		writeBlockedConn(tlsConn, reason, "")
		return
	}
	resp, respBody, err := p.roundTrip(ctx, req, req.URL, dec.PinnedIP)
	if err != nil {
		log.Printf("[egress-proxy] upstream error task_id=%d method=%s host=%s: %v", taskID, req.Method, host, err)
		writeBlockedConn(tlsConn, "upstream request failed", "")
		return
	}
	if blockedReason := p.validateRedirect(ctx, taskID, req.URL, req.Method, resp); blockedReason != "" {
		log.Printf("[egress-proxy] BLOCK redirect task_id=%d method=%s host=%s reason=%s", taskID, req.Method, host, blockedReason)
		writeBlockedConn(tlsConn, blockedReason, "")
		return
	}
	p.callOnExchange(req, req.URL, resp, respBody)
	if err := writeRawResponse(tlsConn, resp, respBody); err != nil {
		return
	}
}

func splitConnectTarget(raw string) (string, string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", errors.New("empty CONNECT target")
	}
	if h, p, err := net.SplitHostPort(raw); err == nil {
		if h == "" || p == "" {
			return "", "", errors.New("invalid CONNECT target")
		}
		return strings.Trim(h, "[]"), p, nil
	}
	// CONNECT without explicit port defaults to 443.
	return strings.Trim(raw, "[]"), "443", nil
}

func (p *Proxy) roundTrip(ctx context.Context, in *http.Request, target *url.URL, pinnedIP net.IP) (*http.Response, []byte, error) {
	reqBody, err := readBodyLimit(in.Body)
	if err != nil {
		return nil, nil, err
	}
	outReq := in.Clone(ctx)
	outReq.URL = new(url.URL)
	*outReq.URL = *target
	outReq.RequestURI = ""
	if in.Host != "" {
		outReq.Host = in.Host
	} else {
		outReq.Host = target.Host
	}
	if reqBody != nil {
		outReq.Body = io.NopCloser(bytes.NewReader(reqBody))
		outReq.ContentLength = int64(len(reqBody))
	} else {
		outReq.Body = nil
		outReq.ContentLength = 0
	}
	removeHopByHopHeaders(outReq.Header)
	outReq.Header.Del("Proxy-Authorization")
	outReq.Header.Del("Proxy-Connection")
	port := targetPort(target)
	pinAddr := net.JoinHostPort(pinnedIP.String(), port)
	tr := &http.Transport{
		Proxy:                 nil,
		DisableKeepAlives:     true,
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 25 * time.Second,
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			d := &net.Dialer{Timeout: proxyDialTimeout}
			return d.DialContext(dctx, "tcp", pinAddr)
		},
	}
	if target.Scheme == "https" {
		var base *tls.Config
		if p.upstream != nil {
			base = p.upstream.Clone()
		} else {
			base = &tls.Config{}
		}
		base.ServerName = target.Hostname()
		if base.MinVersion == 0 {
			base.MinVersion = tls.VersionTLS12
		}
		tr.TLSClientConfig = base
	}
	resp, err := tr.RoundTrip(outReq)
	tr.CloseIdleConnections()
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	respBody, err := readBodyLimit(resp.Body)
	if err != nil {
		return nil, nil, err
	}
	// Preserve the request for OnExchange with the original body.
	recReq := in.Clone(context.Background())
	recReq.URL = new(url.URL)
	*recReq.URL = *target
	recReq.Body = io.NopCloser(bytes.NewReader(reqBody))
	recReq.ContentLength = int64(len(reqBody))
	removeHopByHopHeaders(recReq.Header)
	recReq.Header.Del("Proxy-Authorization")
	recReq.Header.Del("Proxy-Connection")
	outReq.Body = io.NopCloser(bytes.NewReader(reqBody))
	in.Body = io.NopCloser(bytes.NewReader(reqBody))
	_ = recReq
	// Store the sanitized request on a context-free copy for callers via return.
	resp.Request = outReq
	outReq.Body = io.NopCloser(bytes.NewReader(reqBody))
	return resp, respBody, nil
}

func (p *Proxy) callOnExchange(in *http.Request, target *url.URL, resp *http.Response, respBody []byte) {
	if p.onExchange == nil || in == nil || resp == nil {
		return
	}
	req := in.Clone(context.Background())
	req.URL = new(url.URL)
	*req.URL = *target
	// outReq body was already consumed; reading in.Body again is not safe, so
	// use the response's associated request when available.
	if resp.Request != nil {
		req = resp.Request.Clone(context.Background())
		req.URL = new(url.URL)
		*req.URL = *target
	}
	var reqBody []byte
	if req.Body != nil {
		reqBody, _ = io.ReadAll(req.Body)
		req.Body = io.NopCloser(bytes.NewReader(reqBody))
	}
	removeHopByHopHeaders(req.Header)
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	respCopy := &http.Response{StatusCode: resp.StatusCode, Header: resp.Header.Clone(), Proto: resp.Proto}
	p.onExchange(ProxyExchange{Request: req, RequestBody: reqBody, Response: respCopy, ResponseBody: respBody})
}

func (p *Proxy) validateRedirect(ctx context.Context, taskID int64, base *url.URL, method string, resp *http.Response) string {
	if resp == nil || resp.StatusCode < 300 || resp.StatusCode >= 400 || resp.StatusCode == http.StatusNotModified {
		return ""
	}
	loc := strings.TrimSpace(resp.Header.Get("Location"))
	if loc == "" {
		return ""
	}
	ru, err := base.Parse(loc)
	if err != nil || ru.Hostname() == "" || (ru.Scheme != "http" && ru.Scheme != "https") || ru.User != nil {
		return "redirect target is not an allowed http(s) destination"
	}
	redirectMethod := method
	if resp.StatusCode == http.StatusMovedPermanently || resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusSeeOther {
		redirectMethod = http.MethodGet
	}
	dec, err := p.authorizer(ctx, taskID, ru, redirectMethod, true)
	if err != nil {
		return "redirect authorization failed"
	}
	if dec.Release != nil {
		dec.Release()
	}
	if !dec.Allowed {
		if dec.Reason != "" {
			return "redirect blocked: " + dec.Reason
		}
		return "redirect blocked by campaign egress policy"
	}
	return ""
}

func (p *Proxy) leafFor(host string) (*tls.Certificate, error) {
	host = strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	p.leafMu.Lock()
	defer p.leafMu.Unlock()
	if c := p.leafs[host]; c != nil {
		return c, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		return nil, err
	}
	cert := &tls.Certificate{Certificate: [][]byte{der, p.caCert.Raw}, PrivateKey: key}
	p.leafs[host] = cert
	return cert, nil
}

func generateProxyCA() (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		return nil, nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "ARTEX Egress Guard Proxy CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return cert, key, pemBytes, nil
}

func targetPort(u *url.URL) string {
	if u == nil {
		return "80"
	}
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

func readBodyLimit(r io.Reader) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(r, maxProxyBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxProxyBodyBytes {
		return nil, fmt.Errorf("body exceeds %d bytes", maxProxyBodyBytes)
	}
	if len(data) == 0 {
		return nil, nil
	}
	return data, nil
}

var hopByHopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

func removeHopByHopHeaders(h http.Header) {
	if h == nil {
		return
	}
	for _, conn := range h.Values("Connection") {
		for _, name := range strings.Split(conn, ",") {
			if name = strings.TrimSpace(name); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopByHopHeaders {
		h.Del(name)
	}
}

func writeProxyBlock(w http.ResponseWriter, code int, reason string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, "egress blocked: "+reason+"\n")
}

func writeResponse(w http.ResponseWriter, resp *http.Response, body []byte) {
	removeHopByHopHeaders(resp.Header)
	copyHeader := func(dst, src http.Header) {
		for k := range dst {
			dst.Del(k)
		}
		for k, vs := range src {
			for _, v := range vs {
				dst.Add(k, v)
			}
		}
	}
	copyHeader(w.Header(), resp.Header)
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(body)
}

func writeBlockedConn(conn net.Conn, reason, extraHeader string) {
	body := []byte("egress blocked: " + reason + "\n")
	hdr := "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: " + fmt.Sprintf("%d", len(body)) + "\r\n" + extraHeader + "\r\n"
	_, _ = conn.Write([]byte(hdr))
	_, _ = conn.Write(body)
}

func writeRawResponse(conn net.Conn, resp *http.Response, body []byte) error {
	removeHopByHopHeaders(resp.Header)
	var b bytes.Buffer
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", resp.StatusCode, http.StatusText(resp.StatusCode))
	h := resp.Header.Clone()
	h.Set("Content-Length", fmt.Sprintf("%d", len(body)))
	h.Set("Connection", "close")
	if err := h.Write(&b); err != nil {
		return err
	}
	b.WriteString("\r\n")
	b.Write(body)
	_, err := conn.Write(b.Bytes())
	return err
}
