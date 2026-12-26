package egress

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newLedgerTestProxy(t *testing.T, ledger string, now *time.Time) *Proxy {
	t.Helper()
	p, err := NewProxy(ProxyConfig{
		CAFile:     filepath.Join(t.TempDir(), "ca.pem"),
		LedgerPath: ledger,
		Authorizer: func(context.Context, int64, *url.URL, string, bool) (ProxyDecision, error) {
			return ProxyDecision{Allowed: false, Reason: "test deny"}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	if now != nil {
		p.now = func() time.Time { return *now }
	}
	return p
}

func authReqFor(token string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("task:"+token)))
	return req
}

func TestP11EgressLedgerPersistsGrantsAndRevocations(t *testing.T) {
	dir := t.TempDir()
	ledger := filepath.Join(dir, "runtime", "token-broker", "egress-tokens.json")
	base := time.Now()
	p1 := newLedgerTestProxy(t, ledger, &base)
	tok, err := p1.IssueToken(9, time.Hour)
	if err != nil || tok == "" {
		t.Fatalf("IssueToken: %q %v", tok, err)
	}
	if id, ok := p1.authenticate(authReqFor(tok)); !ok || id != 9 {
		t.Fatalf("valid token rejected: id=%d ok=%v", id, ok)
	}
	info, err := os.Stat(ledger)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("ledger mode/stat: %v %v", info, err)
	}
	if dinfo, err := os.Stat(filepath.Dir(ledger)); err != nil || dinfo.Mode().Perm() != 0o700 {
		t.Fatalf("ledger dir mode: %v %v", dinfo, err)
	}
	raw, _ := os.ReadFile(ledger)
	if strings.Contains(string(raw), tok) {
		t.Fatal("ledger persisted raw token; must store hash only")
	}
	p1.Close()

	// Restart: active grant survives until TTL.
	p2 := newLedgerTestProxy(t, ledger, &base)
	if id, ok := p2.authenticate(authReqFor(tok)); !ok || id != 9 {
		t.Fatalf("token lost across restart: id=%d ok=%v", id, ok)
	}
	tok2, err := p2.IssueToken(10, time.Hour)
	if err != nil {
		t.Fatalf("IssueToken 2: %v", err)
	}
	p2.RevokeToken(tok2)
	if _, ok := p2.authenticate(authReqFor(tok2)); ok {
		t.Fatal("revoked token authenticated before restart")
	}
	p2.Close()

	// Restart: revocation persists and token stays rejected; other grant stays.
	p3 := newLedgerTestProxy(t, ledger, &base)
	if _, ok := p3.authenticate(authReqFor(tok2)); ok {
		t.Fatal("revoked token accepted after restart")
	}
	if id, ok := p3.authenticate(authReqFor(tok)); !ok || id != 9 {
		t.Fatalf("unrevoked token rejected after restart: id=%d ok=%v", id, ok)
	}
	// TTL expiry after the simulated clock advances past both grants.
	future := base.Add(2 * time.Hour)
	p3.now = func() time.Time { return future }
	if _, ok := p3.authenticate(authReqFor(tok)); ok {
		t.Fatal("expired token authenticated after restart")
	}
	p3.Close()
}

func TestP11EgressLedgerRejectsInvalidPermissionsAndCorruption(t *testing.T) {
	dir := t.TempDir()
	ledger := filepath.Join(dir, "egress-tokens.json")
	if err := os.WriteFile(ledger, []byte(`{"version":1,"tokens":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewProxy(ProxyConfig{CAFile: filepath.Join(dir, "ca.pem"), LedgerPath: ledger, Authorizer: func(context.Context, int64, *url.URL, string, bool) (ProxyDecision, error) {
		return ProxyDecision{}, nil
	}}); err == nil {
		t.Fatal("world-readable ledger accepted")
	}
	if err := os.Chmod(ledger, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ledger, []byte(`{corrupt`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewProxy(ProxyConfig{CAFile: filepath.Join(dir, "ca.pem"), LedgerPath: ledger, Authorizer: func(context.Context, int64, *url.URL, string, bool) (ProxyDecision, error) {
		return ProxyDecision{}, nil
	}}); err == nil {
		t.Fatal("corrupt ledger accepted")
	}
}
