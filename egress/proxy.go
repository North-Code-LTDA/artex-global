package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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
	CAFile     string
	Authorizer ProxyAuthorizer
	OnExchange func(ProxyExchange)
	// UnixSocket optionally exposes the same authenticated proxy on a local
	// Unix domain socket (0600). The sandbox sidecar uses it so it never needs
	// raw network access to the ARTEX container.
	UnixSocket        string
	UpstreamTLSConfig *tls.Config // optional test hook; verified against system roots by default
	// LedgerPath enables the persistent token broker ledger (0600 JSON outside
	// the sandbox share). Only SHA-256 token hashes are stored; active grants
	// survive a server restart until TTL and revocations are persisted so a
	// revoked credential stays rejected after restart.
	LedgerPath string
}

type proxyTokenGrant struct {
	taskID  int64
	expires time.Time // zero means no expiry (legacy per-task token)
}

type proxyLedgerEntry struct {
	Hash      string `json:"hash"`
	TaskID    int64  `json:"task_id"`
	ExpiresAt int64  `json:"expires_at"`
}

type proxyLedgerFile struct {
	Version int                `json:"version"`
	Tokens  []proxyLedgerEntry `json:"tokens"`
}

// Proxy is a dedicated HTTP(S) MITM proxy for guarded task egress. It
// authenticates per-task tokens, validates and pins the exact upstream IP
// (no second DNS lookup), enforces redirect targets before returning 3xx
// responses, and returns HTTP 403 responses for blocked requests so clients
// cannot mistake a policy block for a transient proxy failure.
type Proxy struct {
	ln         net.Listener
	unixLn     net.Listener
	unixPath   string
	srv        *http.Server
	authorizer ProxyAuthorizer
	onExchange func(ProxyExchange)
	caFile     string
	caCert     *x509.Certificate
	caKey      *ecdsa.PrivateKey
	upstream   *tls.Config

	leafMu sync.Mutex
	leafs  map[string]*proxyLeaf
	now    func() time.Time

	tokMu       sync.Mutex
	tokenGrants map[string]proxyTokenGrant // keyed by SHA-256 hex of the raw token
	taskTokens  map[int64]string           // raw legacy task tokens (in-memory only)
	ledgerPath  string
	// degraded is set when a token-ledger persistence operation fails; while
	// degraded the broker fails closed (rejects all authentication and new
	// issuance) instead of risking a revoked token being resurrected on restart.
	degraded bool

	closeOnce sync.Once
	closed    chan struct{}
	connMu    sync.Mutex
	conns     map[net.Conn]struct{}
	wgMu      sync.Mutex
	wg        sync.WaitGroup
	closing   bool
}

type proxyLeaf struct {
	cert     *tls.Certificate
	notAfter time.Time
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
	if info, statErr := os.Lstat(cfg.CAFile); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("egress proxy: CA path %s is not a regular file", cfg.CAFile)
		}
	}
	caFile, err := os.OpenFile(cfg.CAFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	if err := caFile.Chmod(0o600); err != nil {
		caFile.Close()
		return nil, err
	}
	if _, err := caFile.Write(caPEM); err != nil {
		caFile.Close()
		return nil, err
	}
	if err := caFile.Close(); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &Proxy{
		ln:          ln,
		authorizer:  cfg.Authorizer,
		onExchange:  cfg.OnExchange,
		caFile:      cfg.CAFile,
		caCert:      caCert,
		caKey:       caKey,
		upstream:    cfg.UpstreamTLSConfig,
		leafs:       map[string]*proxyLeaf{},
		tokenGrants: map[string]proxyTokenGrant{},
		taskTokens:  map[int64]string{},
		ledgerPath:  strings.TrimSpace(cfg.LedgerPath),
		closed:      make(chan struct{}),
		conns:       map[net.Conn]struct{}{},
		now:         time.Now,
	}
	if err := p.loadLedger(); err != nil {
		_ = ln.Close()
		return nil, err
	}
	if raw := strings.TrimSpace(cfg.UnixSocket); raw != "" {
		if err := os.MkdirAll(filepath.Dir(raw), 0o700); err != nil {
			_ = ln.Close()
			return nil, err
		}
		if info, statErr := os.Lstat(raw); statErr == nil {
			if info.Mode()&os.ModeSocket == 0 {
				_ = ln.Close()
				return nil, fmt.Errorf("egress proxy: Unix socket path %s exists and is not a socket", raw)
			}
			_ = os.Remove(raw)
		} else if !os.IsNotExist(statErr) {
			_ = ln.Close()
			return nil, statErr
		}
		uln, uerr := net.Listen("unix", raw)
		if uerr != nil {
			_ = ln.Close()
			return nil, uerr
		}
		if cerr := os.Chmod(raw, 0o600); cerr != nil {
			_ = uln.Close()
			_ = os.Remove(raw)
			_ = ln.Close()
			return nil, cerr
		}
		p.unixLn = uln
		p.unixPath = raw
	}
	p.srv = &http.Server{
		Handler:           http.HandlerFunc(p.serveHTTP),
		ReadTimeout:       30 * time.Second,
		ReadHeaderTimeout: 15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	listeners := []net.Listener{ln}
	if p.unixLn != nil {
		listeners = append(listeners, p.unixLn)
	}
	for _, l := range listeners {
		l := l
		go func() {
			if err := p.srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				log.Printf("[egress-proxy] serve: %v", err)
			}
		}()
	}
	return p, nil
}

// Addr returns the proxy listen address (127.0.0.1:port).
func (p *Proxy) Addr() string { return p.ln.Addr().String() }

// CAFile returns the PEM CA path clients must trust.
func (p *Proxy) CAFile() string { return p.caFile }

func (p *Proxy) nowTime() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

// tokenHash returns the key used for token grants/ledger entries so raw
// credentials are never kept in maps or persisted to disk.
func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (p *Proxy) loadLedger() error {
	if p.ledgerPath == "" {
		return nil
	}
	dir := filepath.Dir(p.ledgerPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("egress proxy: ledger dir: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("egress proxy: ledger dir chmod: %w", err)
	}
	info, err := os.Lstat(p.ledgerPath)
	if err != nil {
		if os.IsNotExist(err) {
			return p.persistLedgerLocked()
		}
		return fmt.Errorf("egress proxy: ledger stat: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("egress proxy: ledger %s has invalid type/permissions", p.ledgerPath)
	}
	f, err := os.Open(p.ledgerPath)
	if err != nil {
		return fmt.Errorf("egress proxy: ledger open: %w", err)
	}
	raw, rerr := io.ReadAll(io.LimitReader(f, 4<<20))
	_ = f.Close()
	if rerr != nil {
		return fmt.Errorf("egress proxy: ledger read: %w", rerr)
	}
	var lf proxyLedgerFile
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &lf); err != nil || lf.Version != 1 {
			return fmt.Errorf("egress proxy: ledger corrupt or unsupported version")
		}
	}
	// Fail-closed restart policy: grants from a previous server instance are
	// never resurrected (even if a revocation persist failed during shutdown of
	// the old process). The ledger is validated for corruption/permissions,
	// then cleared; all old tokens are rejected and new ones must be issued by
	// this instance.
	oldCount := len(lf.Tokens)
	p.tokMu.Lock()
	p.tokenGrants = map[string]proxyTokenGrant{}
	p.taskTokens = map[int64]string{}
	err = p.persistLedgerLocked()
	p.tokMu.Unlock()
	if oldCount > 0 {
		log.Printf("[egress-proxy] invalidated %d prior-instance token grant(s) on restart (fail-closed)", oldCount)
	}
	return err
}

// persistLedgerLocked writes the short-lived token grants (hashes only) to the
// 0600 ledger atomically. Caller must hold tokMu (or be in single-threaded init).
func (p *Proxy) persistLedgerLocked() error {
	if p.ledgerPath == "" {
		return nil
	}
	now := p.nowTime().Unix()
	lf := proxyLedgerFile{Version: 1, Tokens: []proxyLedgerEntry{}}
	for hash, grant := range p.tokenGrants {
		if grant.expires.IsZero() {
			continue // legacy per-task tokens stay in memory only
		}
		if !grant.expires.After(p.nowTime()) {
			continue
		}
		lf.Tokens = append(lf.Tokens, proxyLedgerEntry{Hash: hash, TaskID: grant.taskID, ExpiresAt: grant.expires.Unix()})
	}
	raw, err := json.Marshal(lf)
	if err != nil {
		return err
	}
	dir := filepath.Dir(p.ledgerPath)
	tmp, err := os.CreateTemp(dir, ".egress-ledger-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = tmp.Close(); _ = os.Remove(tmpName) }
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, p.ledgerPath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	_ = now
	return nil
}

// TaskProxyURL returns an authenticated proxy URL bound to taskID (stable per
// task for the proxy lifetime). Legacy helper for compatibility/tests; the
// sandboxed runtime uses short-lived per-run tokens issued by IssueToken and
// revoked at run end. Legacy tokens stay in memory only (not persisted).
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
		p.tokenGrants[tokenHash(token)] = proxyTokenGrant{taskID: taskID}
	}
	u := &url.URL{Scheme: "http", User: url.UserPassword("task", token), Host: p.Addr()}
	return u.String(), nil
}

// IssueToken creates a short-lived proxy credential bound to taskID. The token
// is delivered only over the 0600 sandbox broker socket/grant file and revoked
// when the run ends; it never enters worker env/transcripts. The grant is
// persisted (hashed) before returning so it survives restart and revocation is
// durable.
func (p *Proxy) IssueToken(taskID int64, ttl time.Duration) (string, error) {
	if taskID <= 0 {
		return "", errors.New("egress proxy: invalid task id")
	}
	if ttl <= 0 {
		return "", errors.New("egress proxy: token ttl must be positive")
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	token := hex.EncodeToString(buf)
	hash := tokenHash(token)
	p.tokMu.Lock()
	if p.degraded {
		p.tokMu.Unlock()
		return "", errors.New("egress proxy: token broker degraded (fail-closed)")
	}
	p.tokenGrants[hash] = proxyTokenGrant{taskID: taskID, expires: p.nowTime().Add(ttl)}
	if err := p.persistLedgerLocked(); err != nil {
		delete(p.tokenGrants, hash)
		p.degraded = true
		p.tokMu.Unlock()
		return "", fmt.Errorf("egress proxy: persist token ledger: %w", err)
	}
	p.tokMu.Unlock()
	return token, nil
}

// RevokeToken invalidates one credential immediately and durably removes it
// from the persistent ledger so it stays revoked across restarts.
func (p *Proxy) RevokeToken(token string) {
	if token == "" {
		return
	}
	hash := tokenHash(token)
	p.tokMu.Lock()
	_, existed := p.tokenGrants[hash]
	delete(p.tokenGrants, hash)
	if len(p.taskTokens) > 0 {
		for taskID, tok := range p.taskTokens {
			if tok == token {
				delete(p.taskTokens, taskID)
			}
		}
	}
	if existed && p.ledgerPath != "" {
		if err := p.persistLedgerLocked(); err != nil {
			// Fail closed: keep rejecting every token until the ledger is
			// writable again; a restart also invalidates all prior-instance
			// grants, so a revoked token can never be resurrected.
			p.degraded = true
			log.Printf("[egress-proxy] token revocation ledger persist failed (broker degraded): %v", err)
		}
	}
	p.tokMu.Unlock()
}

// ForgetTask evicts a task token and every short-lived grant for that task
// (best-effort cleanup when a task is removed / kill switch).
func (p *Proxy) ForgetTask(taskID int64) {
	p.tokMu.Lock()
	changed := false
	if token := p.taskTokens[taskID]; token != "" {
		delete(p.taskTokens, taskID)
		if _, ok := p.tokenGrants[tokenHash(token)]; ok {
			delete(p.tokenGrants, tokenHash(token))
			changed = true
		}
	}
	for hash, grant := range p.tokenGrants {
		if grant.taskID == taskID {
			if !grant.expires.IsZero() {
				changed = true
			}
			delete(p.tokenGrants, hash)
		}
	}
	if changed && p.ledgerPath != "" {
		if err := p.persistLedgerLocked(); err != nil {
			p.degraded = true
			log.Printf("[egress-proxy] forget-task ledger persist failed (broker degraded): %v", err)
		}
	}
	p.tokMu.Unlock()
}

// Close stops the listener, closes active connections and waits.
func (p *Proxy) Close() {
	p.closeOnce.Do(func() {
		p.wgMu.Lock()
		p.closing = true
		p.wgMu.Unlock()
		close(p.closed)
		_ = p.srv.Close()
		if p.unixPath != "" {
			_ = os.Remove(p.unixPath)
		}
		p.connMu.Lock()
		for c := range p.conns {
			_ = c.Close()
		}
		p.conns = map[net.Conn]struct{}{}
		p.connMu.Unlock()
		done := make(chan struct{})
		go func() {
			p.wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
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
	hash := tokenHash(pass)
	now := p.nowTime()
	expired := false
	p.tokMu.Lock()
	if p.degraded {
		p.tokMu.Unlock()
		return 0, false
	}
	grant, ok := p.tokenGrants[hash]
	if ok && !grant.expires.IsZero() && !now.Before(grant.expires) {
		delete(p.tokenGrants, hash)
		ok = false
		expired = true
	}
	if expired && p.ledgerPath != "" {
		if perr := p.persistLedgerLocked(); perr != nil {
			p.degraded = true
			log.Printf("[egress-proxy] expired token ledger persist failed (broker degraded): %v", perr)
		}
	}
	p.tokMu.Unlock()
	if !ok || grant.taskID <= 0 {
		return 0, false
	}
	return grant.taskID, true
}

func (p *Proxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	p.wgMu.Lock()
	if p.closing {
		p.wgMu.Unlock()
		http.Error(w, "proxy shutting down", http.StatusServiceUnavailable)
		return
	}
	p.wg.Add(1)
	p.wgMu.Unlock()
	defer p.wg.Done()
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
	if r.Host != "" && !validHostHeader(r.Host, target.Hostname(), targetPort(target)) {
		log.Printf("[egress-proxy] BLOCK task_id=%d method=%s host=%s reason=host_header_mismatch", taskID, r.Method, target.Hostname())
		writeProxyBlock(w, http.StatusForbidden, "Host header does not match proxy target")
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
	resp, reqBody, respBody, err := p.roundTrip(ctx, r, target, dec.PinnedIP)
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
	p.callOnExchange(r, target, resp, reqBody, respBody)
	writeResponse(w, r.Method, resp, respBody)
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
	hostHeader := req.Host
	if hostHeader == "" {
		hostHeader = req.URL.Host
	}
	if !validHostHeader(hostHeader, host, port) {
		log.Printf("[egress-proxy] BLOCK task_id=%d method=%s host=%s reason=host_header_mismatch", taskID, req.Method, host)
		writeBlockedConn(tlsConn, "Host header does not match CONNECT target", "")
		return
	}
	req.Host = hostHeader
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
	resp, reqBody, respBody, err := p.roundTrip(ctx, req, req.URL, dec.PinnedIP)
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
	p.callOnExchange(req, req.URL, resp, reqBody, respBody)
	if err := writeRawResponse(tlsConn, req.Method, resp, respBody); err != nil {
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

func (p *Proxy) roundTrip(ctx context.Context, in *http.Request, target *url.URL, pinnedIP net.IP) (*http.Response, []byte, []byte, error) {
	reqBody, err := readBodyLimit(in.Body)
	if err != nil {
		return nil, nil, nil, err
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
		return nil, nil, nil, err
	}
	defer resp.Body.Close()
	respBody, err := readBodyLimit(resp.Body)
	if err != nil {
		return nil, nil, nil, err
	}
	return resp, reqBody, respBody, nil
}

func (p *Proxy) callOnExchange(in *http.Request, target *url.URL, resp *http.Response, reqBody, respBody []byte) {
	if p.onExchange == nil || in == nil || resp == nil {
		return
	}
	req := in.Clone(context.Background())
	req.URL = new(url.URL)
	*req.URL = *target
	removeHopByHopHeaders(req.Header)
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	req.Body = nil
	respCopy := &http.Response{StatusCode: resp.StatusCode, Header: resp.Header.Clone(), Proto: resp.Proto}
	p.onExchange(ProxyExchange{Request: req, RequestBody: reqBody, Response: respCopy, ResponseBody: respBody})
}

func (p *Proxy) validateRedirect(ctx context.Context, taskID int64, base *url.URL, method string, resp *http.Response) string {
	if resp == nil || resp.StatusCode < 300 || resp.StatusCode >= 400 || resp.StatusCode == http.StatusNotModified {
		return ""
	}
	locs := resp.Header.Values("Location")
	if len(locs) == 0 {
		return ""
	}
	if len(locs) > 1 {
		return "multiple redirect Location headers are not allowed"
	}
	loc := strings.TrimSpace(locs[0])
	if loc == "" {
		return ""
	}
	if strings.ContainsAny(loc, "\\\r\n\x00") {
		return "redirect target contains invalid characters"
	}
	for _, r := range loc {
		if r < 0x20 || r == 0x7f {
			return "redirect target contains control characters"
		}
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
	nowFn := p.now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()
	p.leafMu.Lock()
	defer p.leafMu.Unlock()
	if entry := p.leafs[host]; entry != nil && now.Before(entry.notAfter.Add(-time.Hour)) {
		return entry.cert, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		return nil, err
	}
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
	if len(p.leafs) >= 1024 {
		p.leafs = map[string]*proxyLeaf{}
	}
	cert := &tls.Certificate{Certificate: [][]byte{der, p.caCert.Raw}, PrivateKey: key}
	p.leafs[host] = &proxyLeaf{cert: cert, notAfter: tmpl.NotAfter}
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

func validHostHeader(hostHeader, expectedHost, expectedPort string) bool {
	h := strings.TrimSpace(hostHeader)
	if h == "" {
		return false
	}
	host, port := h, ""
	if hh, pp, err := net.SplitHostPort(h); err == nil {
		host, port = hh, pp
	} else if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		host = strings.Trim(h, "[]")
	} else if strings.Count(h, ":") == 1 {
		if i := strings.LastIndexByte(h, ':'); i > 0 {
			host, port = h[:i], h[i+1:]
		}
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	expectedHost = strings.ToLower(strings.TrimSuffix(strings.Trim(expectedHost, "[]"), "."))
	if host == "" || host != expectedHost {
		return false
	}
	if port != "" && expectedPort != "" && port != expectedPort {
		return false
	}
	return true
}

func effectiveContentLength(method string, resp *http.Response, body []byte) (string, bool) {
	if method == http.MethodHead || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified {
		if cl := strings.TrimSpace(resp.Header.Get("Content-Length")); cl != "" {
			return cl, false
		}
		if resp.ContentLength >= 0 && resp.ContentLength != 0 {
			return fmt.Sprintf("%d", resp.ContentLength), false
		}
		if resp.StatusCode == http.StatusNotModified || method == http.MethodHead {
			return "", false
		}
		return "", false
	}
	return fmt.Sprintf("%d", len(body)), true
}

func writeResponse(w http.ResponseWriter, method string, resp *http.Response, body []byte) {
	removeHopByHopHeaders(resp.Header)
	for k := range w.Header() {
		w.Header().Del(k)
	}
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	if cl, set := effectiveContentLength(method, resp, body); set {
		w.Header().Set("Content-Length", cl)
	} else if cl != "" {
		w.Header().Set("Content-Length", cl)
	} else {
		w.Header().Del("Content-Length")
	}
	w.WriteHeader(resp.StatusCode)
	if method != http.MethodHead && resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified {
		_, _ = w.Write(body)
	}
}

func writeBlockedConn(conn net.Conn, reason, extraHeader string) {
	body := []byte("egress blocked: " + reason + "\n")
	hdr := "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: " + fmt.Sprintf("%d", len(body)) + "\r\n" + extraHeader + "\r\n"
	_, _ = conn.Write([]byte(hdr))
	_, _ = conn.Write(body)
}

func writeRawResponse(conn net.Conn, method string, resp *http.Response, body []byte) error {
	removeHopByHopHeaders(resp.Header)
	var b bytes.Buffer
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", resp.StatusCode, http.StatusText(resp.StatusCode))
	h := resp.Header.Clone()
	if cl, set := effectiveContentLength(method, resp, body); set {
		h.Set("Content-Length", cl)
	} else if cl != "" {
		h.Set("Content-Length", cl)
	} else {
		h.Del("Content-Length")
	}
	h.Set("Connection", "close")
	if err := h.Write(&b); err != nil {
		return err
	}
	b.WriteString("\r\n")
	if method != http.MethodHead && resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified {
		b.Write(body)
	}
	_, err := conn.Write(b.Bytes())
	return err
}
