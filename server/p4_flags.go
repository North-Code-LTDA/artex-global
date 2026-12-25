package server

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// P4 feature flags. All default OFF: existing installations keep exactly the
// legacy behavior until an operator explicitly enables a capability.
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
	return s != nil && s.m != nil && s.m.pg != nil && s.m.pg.GetBool(settingDeepDiveEnabled, false)
}

func (s *Server) reconIngestEnabledBool() bool {
	return s != nil && s.m != nil && s.m.pg != nil && s.m.pg.GetBool(settingReconIngestEnabled, false)
}

func (s *Server) bountyToolchainEnabledBool() bool {
	return s != nil && s.m != nil && s.m.pg != nil && s.m.pg.GetBool(settingBountyToolchainEnabled, false)
}

func (s *Server) bountyActiveToolsEnabledBool() bool {
	return s != nil && s.m != nil && s.m.pg != nil && s.m.pg.GetBool(settingBountyActiveToolsEnabled, false)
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
