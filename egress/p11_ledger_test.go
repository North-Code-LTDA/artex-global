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

func TestP11EgressLedgerFailClosedAcrossRestartAndDegradedRevocation(t *testing.T) {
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

	// Fail-closed restart: prior-instance grants are invalidated (a revocation
	// that failed to persist can never be resurrected on restart).
	p2 := newLedgerTestProxy(t, ledger, &base)
	if _, ok := p2.authenticate(authReqFor(tok)); ok {
		t.Fatal("prior-instance token accepted after restart")
	}
	if raw, _ := os.ReadFile(ledger); strings.Contains(string(raw), tokenHash(tok)) {
		t.Fatal("prior-instance token hash still present after fail-closed restart")
	}
	// A new token issued by the new instance works until revoked.
	tok2, err := p2.IssueToken(10, time.Hour)
	if err != nil {
		t.Fatalf("IssueToken 2: %v", err)
	}
	if id, ok := p2.authenticate(authReqFor(tok2)); !ok || id != 10 {
		t.Fatalf("new token rejected: id=%d ok=%v", id, ok)
	}
	p2.RevokeToken(tok2)
	if _, ok := p2.authenticate(authReqFor(tok2)); ok {
		t.Fatal("revoked token authenticated")
	}
	p2.Close()
	p3 := newLedgerTestProxy(t, ledger, &base)
	if _, ok := p3.authenticate(authReqFor(tok2)); ok {
		t.Fatal("revoked token accepted after restart")
	}
	// TTL expiry on a fresh instance.
	tok3, _ := p3.IssueToken(11, time.Minute)
	future := base.Add(2 * time.Minute)
	p3.now = func() time.Time { return future }
	if _, ok := p3.authenticate(authReqFor(tok3)); ok {
		t.Fatal("expired token authenticated")
	}
	p3.Close()

	// Persistence failure on revocation degrades the broker fail-closed: all
	// valid tokens are rejected until restart, and restart invalidates them too.
	p4 := newLedgerTestProxy(t, ledger, &base)
	tok4, _ := p4.IssueToken(12, time.Hour)
	ledgerDir := filepath.Dir(ledger)
	savedLedger, _ := os.ReadFile(ledger)
	if err := os.RemoveAll(ledgerDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ledgerDir, []byte("not-a-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	p4.RevokeToken(tok4)
	if _, ok := p4.authenticate(authReqFor(tok4)); ok {
		t.Fatal("token authenticated after revocation persist failure")
	}
	if _, err := p4.IssueToken(12, time.Hour); err == nil {
		t.Fatal("degraded broker issued a token")
	}
	// Restore old ledger (simulating a restart with the pre-failure file) and
	// verify the token is still rejected after restart.
	_ = os.Remove(ledgerDir)
	if err := os.MkdirAll(ledgerDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ledger, savedLedger, 0o600); err != nil {
		t.Fatal(err)
	}
	p4.Close()
	p5 := newLedgerTestProxy(t, ledger, &base)
	if _, ok := p5.authenticate(authReqFor(tok4)); ok {
		t.Fatal("token from degraded/restarted broker accepted after restart")
	}
	p5.Close()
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
