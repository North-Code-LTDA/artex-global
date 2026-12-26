package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Persistent token broker ledger (P11).
//
// Tool-wrapper tokens are HMAC-signed and verified on every request. A separate
// 0600 ledger in the server data dir (outside the sandbox share) records issued
// token hashes and revocations so (a) a revoked wrapper token stays revoked
// after a server restart until its natural expiry, and (b) an issued token
// remains valid across a planned restart for at most its TTL. Only SHA-256
// hashes are persisted; raw tokens never touch disk or logs.

type toolTokenLedgerEntry struct {
	Hash      string `json:"hash"`
	ExpiresAt int64  `json:"expires_at"`
}

type toolTokenLedgerFile struct {
	Version int                    `json:"version"`
	Issued  []toolTokenLedgerEntry `json:"issued"`
	Revoked []toolTokenLedgerEntry `json:"revoked"`
}

func tokenSHA256(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (s *Server) toolTokenLedgerPath() string {
	if s == nil || s.toolTokenLedgerFile != "" {
		if s == nil {
			return ""
		}
		return s.toolTokenLedgerFile
	}
	base := ""
	if s.m != nil {
		base = s.m.dir
	}
	if strings.TrimSpace(base) == "" {
		return ""
	}
	return filepath.Join(base, "runtime", "token-broker", "tool-tokens.json")
}

// initToolTokenBroker loads the persistent issued/revoked token hashes and
// prunes expired records. Corrupt or world-readable ledgers fail closed by
// resetting to empty (issued tokens must be re-issued; no stale grant accepted).
func (s *Server) initToolTokenBroker() {
	if s == nil {
		return
	}
	s.toolTokenLedgerFile = s.toolTokenLedgerPath()
	s.toolTokenLedgerMu.Lock()
	defer s.toolTokenLedgerMu.Unlock()
	if s.revokedToolTokens == nil {
		s.revokedToolTokens = map[string]int64{}
	}
	if s.issuedToolTokens == nil {
		s.issuedToolTokens = map[string]int64{}
	}
	path := s.toolTokenLedgerFile
	if path == "" {
		return
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Printf("[token-broker] ledger dir unavailable: %v", err)
		return
	}
	_ = os.Chmod(dir, 0o700)
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			_ = s.persistToolTokenLedgerLocked()
		}
		return
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		log.Printf("[token-broker] refusing ledger with invalid type/permissions")
		return
	}
	f, err := os.Open(path)
	if err != nil {
		log.Printf("[token-broker] ledger open: %v", err)
		return
	}
	raw, rerr := io.ReadAll(io.LimitReader(f, 4<<20))
	_ = f.Close()
	if rerr != nil {
		log.Printf("[token-broker] ledger read: %v", rerr)
		return
	}
	var lf toolTokenLedgerFile
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &lf); err != nil || lf.Version != 1 {
			log.Printf("[token-broker] corrupt/unsupported ledger; failing closed to empty")
			_ = s.persistToolTokenLedgerLocked()
			return
		}
	}
	now := time.Now().Unix()
	// Fail-closed restart policy: issued wrapper tokens from a previous server
	// instance are never accepted after restart (all runs/toolchain sessions are
	// gone; a revocation persist failure must not resurrect a revoked token).
	// Revoked tombstones are retained for audit until natural expiry.
	for _, e := range lf.Revoked {
		if validLedgerHash(e.Hash) && e.ExpiresAt > now {
			s.revokedToolTokens[e.Hash] = e.ExpiresAt
		}
	}
	s.issuedToolTokens = map[string]int64{}
	s.toolTokenDegraded = false
	_ = s.persistToolTokenLedgerLocked()
	if len(lf.Issued) > 0 {
		log.Printf("[token-broker] invalidated %d prior-instance tool token(s) on restart (fail-closed)", len(lf.Issued))
	}
}

func validLedgerHash(h string) bool {
	if len(h) != 64 {
		return false
	}
	_, err := hex.DecodeString(h)
	return err == nil
}

// persistToolTokenLedgerLocked writes issued/revoked hashes atomically with
// mode 0600. Caller must hold toolTokenLedgerMu.
func (s *Server) persistToolTokenLedgerLocked() error {
	if s == nil || s.toolTokenLedgerFile == "" {
		return nil
	}
	now := time.Now().Unix()
	lf := toolTokenLedgerFile{Version: 1, Issued: []toolTokenLedgerEntry{}, Revoked: []toolTokenLedgerEntry{}}
	for h, exp := range s.issuedToolTokens {
		if !validLedgerHash(h) || exp <= now {
			continue
		}
		lf.Issued = append(lf.Issued, toolTokenLedgerEntry{Hash: h, ExpiresAt: exp})
	}
	for h, exp := range s.revokedToolTokens {
		if !validLedgerHash(h) || exp <= now {
			continue
		}
		lf.Revoked = append(lf.Revoked, toolTokenLedgerEntry{Hash: h, ExpiresAt: exp})
	}
	raw, err := json.Marshal(lf)
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.toolTokenLedgerFile)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0o700)
	tmp, err := os.CreateTemp(dir, ".tool-tokens-*")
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
	if err := os.Rename(tmpName, s.toolTokenLedgerFile); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// registerIssuedToolToken persists a freshly minted wrapper token hash. On
// persistence failure the token is not handed out (fail-closed).
func (s *Server) registerIssuedToolToken(token string, expires time.Time) error {
	hash := tokenSHA256(token)
	s.toolTokenLedgerMu.Lock()
	defer s.toolTokenLedgerMu.Unlock()
	if s.toolTokenDegraded {
		return fmt.Errorf("token broker degraded (fail-closed)")
	}
	if s.issuedToolTokens == nil {
		s.issuedToolTokens = map[string]int64{}
	}
	if s.revokedToolTokens == nil {
		s.revokedToolTokens = map[string]int64{}
	}
	s.issuedToolTokens[hash] = expires.Unix()
	if err := s.persistToolTokenLedgerLocked(); err != nil {
		delete(s.issuedToolTokens, hash)
		s.toolTokenDegraded = true
		return fmt.Errorf("token broker ledger persist: %w", err)
	}
	return nil
}

func (s *Server) isToolTokenIssued(token string, now int64) bool {
	if s == nil || token == "" {
		return false
	}
	hash := tokenSHA256(token)
	s.toolTokenLedgerMu.Lock()
	defer s.toolTokenLedgerMu.Unlock()
	if s.toolTokenDegraded || s.issuedToolTokens == nil {
		return false
	}
	exp, ok := s.issuedToolTokens[hash]
	if !ok {
		return false
	}
	if exp <= now {
		delete(s.issuedToolTokens, hash)
		return false
	}
	return true
}

// gcToolTokenLedger drops expired entries from memory and the persistent ledger.
func (s *Server) gcToolTokenLedger() {
	if s == nil {
		return
	}
	now := time.Now().Unix()
	s.toolTokenLedgerMu.Lock()
	defer s.toolTokenLedgerMu.Unlock()
	changed := false
	for h, exp := range s.issuedToolTokens {
		if exp <= now {
			delete(s.issuedToolTokens, h)
			changed = true
		}
	}
	for h, exp := range s.revokedToolTokens {
		if exp <= now {
			delete(s.revokedToolTokens, h)
			changed = true
		}
	}
	if changed {
		_ = s.persistToolTokenLedgerLocked()
	}
}
