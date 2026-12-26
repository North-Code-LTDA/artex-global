package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestP11ToolTokenLedgerPersistsIssuedAndRevokedAcrossRestart(t *testing.T) {
	dir := testTempDir(t)
	mk := func() *Server {
		s := &Server{m: &Manager{dir: dir}}
		s.initToolTokenBroker()
		return s
	}
	s1 := mk()
	ledger := s1.toolTokenLedgerPath()
	if ledger == "" {
		t.Fatal("ledger path not resolved")
	}
	hash := strings.Repeat("a", 64)
	token := "v1.7.0." + "9999999999" + "." + strings.Repeat("b", 64)
	exp := time.Now().Add(time.Hour)
	if err := s1.registerIssuedToolToken(token, exp); err != nil {
		t.Fatalf("register: %v", err)
	}
	_ = hash
	info, err := os.Stat(ledger)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("ledger mode/stat: %v %v", info, err)
	}
	raw, _ := os.ReadFile(ledger)
	if strings.Contains(string(raw), token) {
		t.Fatal("ledger stored raw token")
	}
	if !s1.isToolTokenIssued(token, time.Now().Unix()) {
		t.Fatal("issued token not found")
	}
	s2 := mk()
	if s2.isToolTokenIssued(token, time.Now().Unix()) {
		t.Fatal("prior-instance tool token still issued after fail-closed restart")
	}
	// Revoke on the new instance and verify the tombstone persists across restart
	// while issued tokens are never resurrected.
	tok2 := "v1.7.0." + "9999999999" + "." + strings.Repeat("d", 64)
	if err := s2.registerIssuedToolToken(tok2, exp); err != nil {
		t.Fatal(err)
	}
	s2.revokeToolToken(tok2, exp)
	if s2.isToolTokenIssued(tok2, time.Now().Unix()) || !s2.isToolTokenRevoked(tok2, time.Now().Unix()) {
		t.Fatal("revocation state wrong in memory")
	}
	s3 := mk()
	if s3.isToolTokenIssued(tok2, time.Now().Unix()) || s3.isToolTokenIssued(token, time.Now().Unix()) {
		t.Fatal("old/revoked token still issued after restart")
	}
	if !s3.isToolTokenRevoked(tok2, time.Now().Unix()) {
		t.Fatal("revocation tombstone did not survive restart")
	}
	raw, _ = os.ReadFile(ledger)
	if !strings.Contains(string(raw), tokenSHA256(tok2)) {
		t.Fatal("revoked hash not persisted")
	}
}

func TestP11ToolTokenLedgerCorruptFailsClosed(t *testing.T) {
	dir := testTempDir(t)
	ledger := filepath.Join(dir, "runtime", "token-broker", "tool-tokens.json")
	if err := os.MkdirAll(filepath.Dir(ledger), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ledger, []byte("{corrupt"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{dir: dir}}
	s.initToolTokenBroker()
	if s.isToolTokenIssued("v1.1.0.1."+strings.Repeat("c", 64), time.Now().Unix()) {
		t.Fatal("corrupt/world-readable ledger yielded a valid token")
	}
	// A fresh server with a clean ledger can be initialized and written.
	_ = os.Remove(ledger)
	s2 := &Server{m: &Manager{dir: dir}}
	s2.initToolTokenBroker()
	info, err := os.Stat(ledger)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("fresh ledger mode/stat: %v %v", info, err)
	}
}

func TestP11ToolTokenLedgerDegradedOnPersistFailureAndRestart(t *testing.T) {
	dir := testTempDir(t)
	s := &Server{m: &Manager{dir: dir}}
	s.initToolTokenBroker()
	ledger := s.toolTokenLedgerPath()
	token := "v1.7.0." + "9999999999" + "." + strings.Repeat("e", 64)
	exp := time.Now().Add(time.Hour)
	if err := s.registerIssuedToolToken(token, exp); err != nil {
		t.Fatalf("register: %v", err)
	}
	saved, err := os.ReadFile(ledger)
	if err != nil {
		t.Fatal(err)
	}
	// Make the ledger path unwritable by replacing its directory with a file.
	ledgerDir := filepath.Dir(ledger)
	if err := os.RemoveAll(ledgerDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ledgerDir, []byte("not-a-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.revokeToolToken(token, exp)
	if !s.toolTokenDegraded {
		t.Fatal("broker not marked degraded after revoke persist failure")
	}
	if s.isToolTokenIssued(token, time.Now().Unix()) || s.isToolTokenRevoked(token, time.Now().Unix()) == false {
		// revoked map in memory is true, but issued must be false/degraded
		if s.isToolTokenIssued(token, time.Now().Unix()) {
			t.Fatal("degraded broker still reports token issued")
		}
	}
	if err := s.registerIssuedToolToken(token, exp); err == nil {
		t.Fatal("degraded broker issued a token")
	}
	// Restore the pre-failure ledger (simulating restart with old file):
	// prior-instance issued tokens must still be rejected fail-closed.
	_ = os.Remove(ledgerDir)
	if err := os.MkdirAll(ledgerDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ledger, saved, 0o600); err != nil {
		t.Fatal(err)
	}
	s2 := &Server{m: &Manager{dir: dir}}
	s2.initToolTokenBroker()
	if s2.isToolTokenIssued(token, time.Now().Unix()) {
		t.Fatal("prior-instance tool token accepted after restart")
	}
	if err := s2.registerIssuedToolToken(token, exp); err != nil {
		t.Fatalf("fresh broker should recover after restart: %v", err)
	}
}
