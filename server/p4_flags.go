package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"time"
)

// P4 feature flags. Capacity features default ON when their prerequisite
// (campaign/scope/RoE) exists; an explicit operator false (legacy setting or
// capability profile override) or the egress kill switch disables them.
const (
	settingDeepDiveEnabled          = "deep_dive_enabled"
	settingReconIngestEnabled       = "recon_ingest_enabled"
	settingBountyToolchainEnabled   = "bounty_toolchain_enabled"
	settingBountyActiveToolsEnabled = "bounty_active_tools_enabled"
	settingBountyPassiveDatasources = "bounty_passive_datasources"
	// settingToolAPIToken holds the per-install bearer token used by in-container
	// tool wrappers to call /api/toolchain/*. Never exposed via settings APIs.
	settingToolAPIToken = "tool_api_token"
)

// Known passive/third-party datasource identifiers accepted in the explicit
// allowlist. Passive recon is denied unless the operator configures at least one.
var knownPassiveDatasources = map[string]bool{
	"crtsh": true, "hackertarget": true, "alienvault": true, "certspotter": true,
	"github": true, "wayback": true, "commoncrawl": true, "otx": true, "urlscan": true,
	"virustotal": true, "threatbook": true, "fofa": true, "shodan": true, "quake": true,
	"passivedns": true, "bufferover": true, "dnsdumpster": true, "riddler": true,
}

func (s *Server) deepDiveEnabledBool() bool {
	return s.capabilityFeatureEnabled(CapFeatureDeepDive, "bounty")
}

func (s *Server) reconIngestEnabledBool() bool {
	return s.capabilityFeatureEnabled(CapFeatureReconIngest, "bounty")
}

func (s *Server) bountyToolchainEnabledBool() bool {
	return s.capabilityFeatureEnabled(CapFeatureToolchain, "bounty")
}

func (s *Server) bountyActiveToolsEnabledBool() bool {
	return s.capabilityFeatureEnabled(CapFeatureActiveTools, "bounty")
}

func (s *Server) deepDiveEnabledForMode(mode string) bool {
	return s.capabilityFeatureEnabled(CapFeatureDeepDive, mode)
}

func (s *Server) toolchainEnabledForMode(mode string) bool {
	return s.capabilityFeatureEnabled(CapFeatureToolchain, mode)
}

func (s *Server) activeToolsEnabledForMode(mode string) bool {
	return s.capabilityFeatureEnabled(CapFeatureActiveTools, mode)
}

// settingBoolDefaultTrue reads a legacy boolean feature setting with a
// default-true/missing contract while remaining fail-closed on DB errors.
func (s *Server) settingBoolDefaultTrue(key string) bool {
	if s == nil || s.m == nil || s.m.pg == nil {
		return false
	}
	v, ok, err := s.m.pg.GetSetting(key)
	if err != nil {
		return false
	}
	if !ok {
		return true
	}
	return v == "true" || v == "1"
}

func (s *Server) passiveDatasources() []string {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	raw, _, _ := s.m.pg.GetSetting(settingBountyPassiveDatasources)
	return parseDatasources(raw)
}

func parseDatasources(raw string) []string {
	seen := map[string]bool{}
	var out []string
	for _, part := range strings.FieldsFunc(strings.ToLower(raw), func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\t'
	}) {
		part = strings.TrimSpace(part)
		if part == "" || seen[part] {
			continue
		}
		seen[part] = true
		out = append(out, part)
	}
	sort.Strings(out)
	return out
}

// normalizePassiveDatasources validates and canonicalizes the configured
// allowlist. Unknown names are rejected so typos cannot silently stay unusable.
func normalizePassiveDatasources(raw string) (string, error) {
	list := parseDatasources(raw)
	for _, ds := range list {
		if !knownPassiveDatasources[ds] {
			return "", fmt.Errorf("unknown passive datasource %q", ds)
		}
	}
	return strings.Join(list, ","), nil
}

// toolAPIToken returns (creating once) the internal wrapper bearer token. The
// token is stored in settings and never returned by any user-facing API.
func (s *Server) toolAPIToken() (string, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return "", fmt.Errorf("database unavailable")
	}
	s.toolTokenMu.Lock()
	defer s.toolTokenMu.Unlock()
	if v, ok, err := s.m.pg.GetSetting(settingToolAPIToken); err == nil && ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v), nil
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	token := hex.EncodeToString(buf)
	if _, err := s.m.pg.InsertSettingIfAbsent(settingToolAPIToken, token); err != nil {
		return "", err
	}
	v, _, err := s.m.pg.GetSetting(settingToolAPIToken)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(v) == "" {
		if err := s.m.pg.SetSetting(settingToolAPIToken, token); err != nil {
			return "", err
		}
		return token, nil
	}
	return strings.TrimSpace(v), nil
}

const (
	// toolTokenTTL is the legacy default lifetime for per-run wrapper tokens.
	// P10 raises the hard ceiling to 24h so the configurable per-profile TTL
	// (default 4h) always leaves margin over the 7200s toolchain timeout cap.
	toolTokenTTL    = 4 * time.Hour
	toolTokenMaxTTL = 24 * time.Hour
)

// toolTokenFor derives a short-lived tool-wrapper token bound to one task and
// intent. The global secret in settings is only an HMAC key and is never sent
// to agents/wrappers. Leaking a per-run token cannot authorize another task or
// intent, and it expires.
func (s *Server) toolTokenFor(taskID, intentID int64) (string, error) {
	return s.toolTokenForTTL(taskID, intentID, toolTokenTTL)
}

// toolTokenForTTL derives a wrapper token with an explicit lifetime (per-run
// grants use a short TTL and are revoked on run completion).
func (s *Server) toolTokenForTTL(taskID, intentID int64, ttl time.Duration) (string, error) {
	if taskID <= 0 {
		return "", fmt.Errorf("task_id is required for tool token")
	}
	if ttl <= 0 || ttl > toolTokenMaxTTL {
		ttl = toolTokenTTL
	}
	secret, err := s.toolAPIToken()
	if err != nil {
		return "", err
	}
	exp := time.Now().Add(ttl).Unix()
	payload := fmt.Sprintf("v1.%d.%d.%d", taskID, intentID, exp)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte("artex-tool-wrapper|" + payload))
	token := payload + "." + hex.EncodeToString(mac.Sum(nil))
	// P11 persistent broker ledger: issue must be durable so revocation state
	// survives restart and a failed ledger write never yields an untracked token.
	if err := s.registerIssuedToolToken(token, time.Unix(exp, 0)); err != nil {
		return "", err
	}
	return token, nil
}

// revokeToolToken records a token revocation (hashed) until its natural expiry
// and persists it so the revocation survives a server restart.
func (s *Server) revokeToolToken(token string, until time.Time) {
	if s == nil || strings.TrimSpace(token) == "" {
		return
	}
	now := time.Now()
	hash := tokenSHA256(token)
	exp := until.Unix()
	if exp <= now.Unix() {
		exp = now.Add(5 * time.Minute).Unix()
	}
	s.toolTokenLedgerMu.Lock()
	if s.revokedToolTokens == nil {
		s.revokedToolTokens = map[string]int64{}
	}
	if s.issuedToolTokens != nil {
		delete(s.issuedToolTokens, hash)
	}
	for t, e := range s.revokedToolTokens {
		if e <= now.Unix() {
			delete(s.revokedToolTokens, t)
		}
	}
	s.revokedToolTokens[hash] = exp
	if err := s.persistToolTokenLedgerLocked(); err != nil {
		s.toolTokenDegraded = true
		log.Printf("[token-broker] revoke ledger persist failed (broker degraded): %v", err)
	}
	s.toolTokenLedgerMu.Unlock()
}

func (s *Server) isToolTokenRevoked(token string, now int64) bool {
	if s == nil || token == "" {
		return false
	}
	hash := tokenSHA256(token)
	s.toolTokenLedgerMu.Lock()
	defer s.toolTokenLedgerMu.Unlock()
	if s.revokedToolTokens == nil {
		return false
	}
	exp, ok := s.revokedToolTokens[hash]
	if !ok {
		return false
	}
	if exp <= now {
		delete(s.revokedToolTokens, hash)
		return false
	}
	return true
}

// validateToolToken verifies a per-run wrapper token against the task/intent
// in the request body. Constant-time signature comparison; fail-closed.
func (s *Server) validateToolToken(token string, taskID, intentID int64) bool {
	if taskID <= 0 || strings.TrimSpace(token) == "" {
		return false
	}
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 5 || parts[0] != "v1" {
		return false
	}
	tokTask, err1 := strconv.ParseInt(parts[1], 10, 64)
	tokIntent, err2 := strconv.ParseInt(parts[2], 10, 64)
	exp, err3 := strconv.ParseInt(parts[3], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return false
	}
	if tokTask != taskID || tokIntent != intentID {
		return false
	}
	now := time.Now().Unix()
	if exp < now || exp > now+int64((toolTokenMaxTTL+5*time.Minute)/time.Second) {
		return false
	}
	if s.isToolTokenRevoked(token, now) {
		return false
	}
	secret, err := s.toolAPIToken()
	if err != nil || secret == "" {
		return false
	}
	payload := fmt.Sprintf("v1.%d.%d.%d", tokTask, tokIntent, exp)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte("artex-tool-wrapper|" + payload))
	expected := hex.EncodeToString(mac.Sum(nil))
	if len(parts[4]) != len(expected) {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(parts[4]), []byte(expected)) != 1 {
		return false
	}
	// Signature valid: require a ledger issuance record (unrevoked) as the
	// persistent broker source of truth.
	return s.isToolTokenIssued(token, now)
}
