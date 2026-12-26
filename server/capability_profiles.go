package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/report"
)

const settingCapabilityProfiles = "capability_profiles"

// Capability feature identifiers exposed by GET/PUT /api/capabilities.
const (
	CapFeatureDeepDive            = "deep_dive"
	CapFeatureReconIngest         = "recon_ingest"
	CapFeatureToolchain           = "toolchain"
	CapFeatureActiveTools         = "active_tools"
	CapFeatureFindingVerification = "finding_verification"
	CapFeatureNonProxyTools       = "non_proxy_tools"
	CapFeatureWebSearch           = "web_search"
	CapFeatureMCPTools            = "mcp_tools"
	CapFeatureRawSockets          = "raw_sockets"
	CapFeatureNetworkSessions     = "network_sessions"
	CapFeatureInteractiveShell    = "interactive_shell"
	CapFeatureBackgroundTasks     = "background_tasks"
)

var capabilityFeatureKeys = []string{
	CapFeatureDeepDive, CapFeatureReconIngest, CapFeatureToolchain, CapFeatureActiveTools,
	CapFeatureFindingVerification, CapFeatureNonProxyTools, CapFeatureWebSearch,
	CapFeatureMCPTools, CapFeatureRawSockets, CapFeatureNetworkSessions, CapFeatureInteractiveShell, CapFeatureBackgroundTasks,
}

// Capability limit identifiers (all configurable with high sanity bounds).
const (
	CapLimitDeepDiveDefaultTurns    = "deep_dive_default_turns"
	CapLimitDeepDiveMaxTurns        = "deep_dive_max_turns"
	CapLimitDeepDiveDefaultDuration = "deep_dive_default_duration_sec"
	CapLimitDeepDiveMaxDuration     = "deep_dive_max_duration_sec"
	CapLimitToolchainDefaultTimeout = "toolchain_default_timeout_sec"
	CapLimitToolchainMaxTimeout     = "toolchain_max_timeout_sec"
	CapLimitToolchainSqlmapTimeout  = "toolchain_sqlmap_max_timeout_sec"
	CapLimitToolchainTokenTTL       = "toolchain_token_ttl_sec"
	CapLimitToolchainOutputBytes    = "toolchain_max_output_bytes"
	CapLimitToolchainStderrBytes    = "toolchain_stderr_max_bytes"
	CapLimitToolchainDNSRate        = "toolchain_dns_rate_limit"
	CapLimitToolchainMaxDepth       = "toolchain_max_depth"
	CapLimitCampaignPlannerBytes    = "campaign_planner_context_bytes"
	CapLimitCampaignWorkerBytes     = "campaign_worker_context_bytes"
	CapLimitAutoBindCap             = "auto_bind_max_per_finding"
	CapLimitAutoBindPrefilter       = "auto_bind_prefilter_limit"
	CapLimitRedteamMaxActions       = "redteam_max_actions"
	CapLimitRedteamMaxTechniques    = "redteam_max_techniques"
	CapLimitRedteamMaxFindings      = "redteam_max_findings"
	CapLimitConfinedFileBytes       = "confined_file_max_bytes"
	CapLimitSandboxMaxTimeout       = "sandbox_max_timeout_sec"
	CapLimitAttachmentMaxBytes      = "attachment_max_bytes"
	CapLimitAttachmentTotalBytes    = "attachment_total_max_bytes"
	CapLimitReportTemplateMaxBytes  = "report_template_max_bytes"
	CapLimitReportRenderMaxBytes    = "report_render_max_bytes"
	CapLimitAPITokenMinTTL          = "api_token_min_ttl_sec"
	CapLimitAPITokenDefaultTTL      = "api_token_default_ttl_sec"
	CapLimitAPITokenMaxTTL          = "api_token_max_ttl_sec"
	CapLimitNetworkSessionMaxActive = "network_session_max_active"
	CapLimitNetworkSessionMaxTTL    = "network_session_max_ttl_sec"
)

var capabilityLimitDefaults = map[string]int64{
	CapLimitDeepDiveDefaultTurns:    160,
	CapLimitDeepDiveMaxTurns:        320,
	CapLimitDeepDiveDefaultDuration: 3600,  // 60m
	CapLimitDeepDiveMaxDuration:     14400, // 4h
	CapLimitToolchainDefaultTimeout: 300,
	CapLimitToolchainMaxTimeout:     1800,
	CapLimitToolchainSqlmapTimeout:  1200,
	CapLimitToolchainTokenTTL:       14400, // 4h (max 7200s run + 300s margin),

	CapLimitToolchainOutputBytes:   16 << 20,
	CapLimitToolchainStderrBytes:   1 << 20,
	CapLimitToolchainDNSRate:       20,
	CapLimitToolchainMaxDepth:      5,
	CapLimitCampaignPlannerBytes:   24000,
	CapLimitCampaignWorkerBytes:    16000,
	CapLimitAutoBindCap:            25,
	CapLimitAutoBindPrefilter:      10000,
	CapLimitRedteamMaxActions:      500,
	CapLimitRedteamMaxTechniques:   200,
	CapLimitRedteamMaxFindings:     100,
	CapLimitConfinedFileBytes:      64 << 20,
	CapLimitSandboxMaxTimeout:      1800,
	CapLimitAttachmentMaxBytes:     10 << 20,
	CapLimitAttachmentTotalBytes:   25 << 20,
	CapLimitReportTemplateMaxBytes: 20000,
	CapLimitReportRenderMaxBytes:   512 << 10,
	CapLimitAPITokenMinTTL:         60,
	CapLimitAPITokenDefaultTTL:     86400,
	CapLimitAPITokenMaxTTL:         30 * 24 * 3600,
	// P12 managed network sessions (pivots/SOCKS/port-forward/listeners).
	CapLimitNetworkSessionMaxActive: 8,
	CapLimitNetworkSessionMaxTTL:    3600,
}

var capabilityLimitBounds = map[string][2]int64{
	CapLimitDeepDiveDefaultTurns:    {1, 100000},
	CapLimitDeepDiveMaxTurns:        {1, 100000},
	CapLimitDeepDiveDefaultDuration: {60, 86400},
	CapLimitDeepDiveMaxDuration:     {60, 86400},
	CapLimitToolchainDefaultTimeout: {5, 7200},
	CapLimitToolchainMaxTimeout:     {5, 7200},
	CapLimitToolchainSqlmapTimeout:  {5, 7200},
	CapLimitToolchainTokenTTL:       {300, 86400},
	CapLimitToolchainOutputBytes:    {64 << 10, 256 << 20},
	CapLimitToolchainStderrBytes:    {16 << 10, 64 << 20},
	CapLimitToolchainDNSRate:        {1, 500},
	CapLimitToolchainMaxDepth:       {1, 10},
	CapLimitCampaignPlannerBytes:    {1024, 1 << 20},
	CapLimitCampaignWorkerBytes:     {1024, 1 << 20},
	CapLimitAutoBindCap:             {1, 1000},
	CapLimitAutoBindPrefilter:       {10, 200000},
	CapLimitRedteamMaxActions:       {1, 100000},
	CapLimitRedteamMaxTechniques:    {1, 100000},
	CapLimitRedteamMaxFindings:      {1, 100000},
	CapLimitConfinedFileBytes:       {1 << 20, 1 << 30},
	CapLimitSandboxMaxTimeout:       {30, 7200},
	CapLimitAttachmentMaxBytes:      {64 << 10, 100 << 20},
	CapLimitAttachmentTotalBytes:    {256 << 10, 512 << 20},
	CapLimitReportTemplateMaxBytes:  {1024, 1 << 20},
	CapLimitReportRenderMaxBytes:    {4 << 10, 8 << 20},
	CapLimitAPITokenMinTTL:          {30, 3600},
	CapLimitAPITokenDefaultTTL:      {60, 30 * 24 * 3600},
	CapLimitAPITokenMaxTTL:          {300, 365 * 24 * 3600},
	CapLimitNetworkSessionMaxActive: {1, 16},
	CapLimitNetworkSessionMaxTTL:    {30, 7200},
}

// capabilityProfileOverride stores explicit operator overrides for one mode.
// Pointer/map presence distinguishes "unset" from explicit false/0.
type capabilityProfileOverride struct {
	Features map[string]*bool  `json:"features,omitempty"`
	Limits   map[string]*int64 `json:"limits,omitempty"`
}

type capabilityProfilesOverride map[string]capabilityProfileOverride

type capabilityProfileView struct {
	Features       map[string]bool   `json:"features"`
	FeatureOrigins map[string]string `json:"feature_origins"`
	Limits         map[string]int64  `json:"limits"`
	LimitOrigins   map[string]string `json:"limit_origins"`
}

type capabilityAuditEntry struct {
	ID        int64           `json:"id"`
	Actor     string          `json:"actor"`
	Action    string          `json:"action"`
	Detail    json.RawMessage `json:"detail"`
	CreatedAt time.Time       `json:"created_at"`
}

func normalizeCapabilityMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case db.EngagementModeBounty:
		return db.EngagementModeBounty
	case db.EngagementModeRedteam:
		return db.EngagementModeRedteam
	default:
		return db.EngagementModePentest
	}
}

func (s *Server) loadCapabilityOverrides() capabilityProfilesOverride {
	out := capabilityProfilesOverride{}
	if s == nil || s.m == nil || s.m.pg == nil {
		return out
	}
	raw, ok, err := s.m.pg.GetSetting(settingCapabilityProfiles)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return out
	}
	var parsed capabilityProfilesOverride
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		log.Printf("[capabilities] ignoring invalid %s setting: %v", settingCapabilityProfiles, err)
		return out
	}
	for mode := range parsed {
		n := normalizeCapabilityMode(mode)
		if ov, ok := parsed[mode]; ok {
			out[n] = ov
		}
	}
	return out
}

func (s *Server) saveCapabilityOverrides(ov capabilityProfilesOverride) error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return errors.New("database unavailable")
	}
	if len(ov) == 0 {
		return s.m.pg.SetSetting(settingCapabilityProfiles, "{}")
	}
	raw, err := json.Marshal(ov)
	if err != nil {
		return err
	}
	return s.m.pg.SetSetting(settingCapabilityProfiles, string(raw))
}

// isSandboxUnsupportedCapability reports capability features that still lack a
// supported execution path inside the per-run rootless sandbox (no PTY shell /
// background task manager hooked to sandbox sessions yet). P11 re-enabled
// MCP/browser/web_search with verified sandbox/proxy routing. Raw sockets are
// not hard-blocked but require explicit operator opt-in via the raw_sockets
// capability profile for pentest/redteam (bounty stays proxy-only).
func isSandboxUnsupportedCapability(feature string) bool {
	switch feature {
	case CapFeatureInteractiveShell, CapFeatureBackgroundTasks:
		return true
	}
	return false
}

func (s *Server) capabilityPrerequisites() map[string]bool {
	return map[string]bool{
		"campaign_enabled":   s.campaignEnabled(),
		"egress_guard":       s != nil && s.m != nil && s.m.pg != nil && s.m.pg.GetBool(settingEgressGuardEnabled, true),
		"egress_kill_switch": s != nil && s.m != nil && s.m.pg != nil && s.m.pg.GetBool(settingEgressKillSwitch, false),
	}
}

func (s *Server) defaultCapabilityFeature(mode, feature string) (bool, string) {
	if isSandboxUnsupportedCapability(feature) {
		return false, "unsupported_in_sandbox"
	}
	if feature == CapFeatureRawSockets {
		if mode == db.EngagementModeBounty {
			return false, "bounty_proxy_only"
		}
		// Explicit opt-in only: raw sockets are never enabled by default.
		return false, "explicit_roes_opt_in"
	}
	if feature == CapFeatureNetworkSessions {
		if mode == db.EngagementModeBounty {
			return false, "bounty_proxy_only"
		}
		return true, "default"
	}
	return true, "default"
}

func legacySettingForCapability(feature, mode string) string {
	switch feature {
	case CapFeatureDeepDive:
		return settingDeepDiveEnabled
	case CapFeatureReconIngest:
		return settingReconIngestEnabled
	case CapFeatureFindingVerification:
		return db.SettingFindingVerificationEnabled
	case CapFeatureToolchain:
		if mode == db.EngagementModeBounty {
			return settingBountyToolchainEnabled
		}
	case CapFeatureActiveTools:
		if mode == db.EngagementModeBounty {
			return settingBountyActiveToolsEnabled
		}
	case CapFeatureNonProxyTools:
		if mode == db.EngagementModeBounty {
			return settingBountyNonProxyToolsEnabled
		}
	}
	return ""
}

func (s *Server) explicitBoolSetting(key string) (bool, bool) {
	if s == nil || s.m == nil || s.m.pg == nil || key == "" {
		return false, false
	}
	raw, ok, err := s.m.pg.GetSetting(key)
	if err != nil || !ok {
		return false, false
	}
	return raw == "true" || raw == "1", true
}

func (s *Server) capabilityFeatureValue(feature, mode string) (bool, string) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return false, "unavailable"
	}
	return s.capabilityFeatureValueSnapshot(feature, mode, s.loadCapabilityOverrides(), s.capabilityPrerequisites())
}

// capabilityFeatureValueSnapshot resolves a feature against an already-loaded
// override map and prerequisite snapshot (avoids repeated DB reads in the
// budget estimator capability loop).
func (s *Server) capabilityFeatureValueSnapshot(feature, mode string, overrides capabilityProfilesOverride, prereq map[string]bool) (bool, string) {
	mode = normalizeCapabilityMode(mode)
	if s == nil || s.m == nil || s.m.pg == nil {
		return false, "unavailable"
	}
	val, origin := s.defaultCapabilityFeature(mode, feature)
	if isSandboxUnsupportedCapability(feature) {
		return false, origin
	}
	ov, hasOverride := overrides[mode]
	if hasOverride && ov.Features != nil {
		if p, ok := ov.Features[feature]; ok && p != nil {
			val, origin = *p, "override"
		} else if key := legacySettingForCapability(feature, mode); key != "" {
			if v, ok := s.explicitBoolSetting(key); ok {
				val, origin = v, "setting_override"
			}
		}
	} else if key := legacySettingForCapability(feature, mode); key != "" {
		if v, ok := s.explicitBoolSetting(key); ok {
			val, origin = v, "setting_override"
		}
	}
	// Kill switch is a hard boundary and always wins (including raw_sockets).
	if prereq["egress_kill_switch"] && (feature == CapFeatureToolchain || feature == CapFeatureActiveTools ||
		feature == CapFeatureNonProxyTools || feature == CapFeatureWebSearch || feature == CapFeatureMCPTools ||
		feature == CapFeatureRawSockets || feature == CapFeatureNetworkSessions) {
		return false, "kill_switch"
	}
	// Raw sockets require explicit opt-in and never apply to bounty proxy-only
	// tasks even if an old override exists.
	if feature == CapFeatureRawSockets {
		if mode == db.EngagementModeBounty {
			return false, "bounty_proxy_only"
		}
		if !val {
			return false, origin
		}
		return true, "override"
	}
	if feature == CapFeatureNetworkSessions && mode == db.EngagementModeBounty {
		return false, "bounty_proxy_only"
	}
	if mode == db.EngagementModeBounty && !prereq["campaign_enabled"] {
		switch feature {
		case CapFeatureReconIngest, CapFeatureToolchain, CapFeatureActiveTools, CapFeatureFindingVerification,
			CapFeatureNonProxyTools, CapFeatureWebSearch, CapFeatureMCPTools:
			return false, "prerequisite_campaign_off"
		}
	}
	return val, origin
}

func (s *Server) capabilityFeatureEnabled(feature, mode string) bool {
	val, _ := s.capabilityFeatureValue(feature, mode)
	return val
}

func (s *Server) capabilityLimitValue(key, mode string) int64 {
	def, ok := capabilityLimitDefaults[key]
	if !ok {
		return 0
	}
	mode = normalizeCapabilityMode(mode)
	if s == nil || s.m == nil || s.m.pg == nil {
		return def
	}
	if ov, ok := s.loadCapabilityOverrides()[mode]; ok && ov.Limits != nil {
		if p, ok := ov.Limits[key]; ok && p != nil && *p > 0 {
			return *p
		}
	}
	return def
}

func (s *Server) capabilityLimitInt(key, mode string) int {
	return int(s.capabilityLimitValue(key, mode))
}

// capabilityGlobalLimitValue returns the max of a limit across all three mode
// profiles (used for global deep-dive hard sanity bounds).
func (s *Server) capabilityGlobalLimitValue(key string) int64 {
	modes := []string{db.EngagementModeBounty, db.EngagementModePentest, db.EngagementModeRedteam}
	maxVal := int64(0)
	for _, m := range modes {
		if v := s.capabilityLimitValue(key, m); v > maxVal {
			maxVal = v
		}
	}
	return maxVal
}

// Global knobs have no task-mode context at their call sites; they use the
// conservative minimum across all mode profiles and expose the exact effective
// value as global_limits in GET /api/capabilities.
var capabilityGlobalLimitKeys = []string{
	CapLimitCampaignPlannerBytes,
	CapLimitCampaignWorkerBytes,
	CapLimitAutoBindCap,
	CapLimitAutoBindPrefilter,
	CapLimitAttachmentMaxBytes,
	CapLimitAttachmentTotalBytes,
	CapLimitReportTemplateMaxBytes,
	CapLimitReportRenderMaxBytes,
	CapLimitAPITokenMinTTL,
	CapLimitAPITokenDefaultTTL,
	CapLimitAPITokenMaxTTL,
}

func isCapabilityGlobalLimitKey(key string) bool {
	for _, k := range capabilityGlobalLimitKeys {
		if key == k {
			return true
		}
	}
	return false
}

func (s *Server) capabilityGlobalMinLimitValue(key string) (int64, string) {
	modes := []string{db.EngagementModeBounty, db.EngagementModePentest, db.EngagementModeRedteam}
	ov := s.loadCapabilityOverrides()
	anyOverride := false
	var minVal int64
	first := true
	for _, m := range modes {
		v := capabilityLimitDefaults[key]
		if p, ok := ov[m]; ok && p.Limits != nil {
			if ptr, ok := p.Limits[key]; ok && ptr != nil && *ptr > 0 {
				v = *ptr
				anyOverride = true
			}
		}
		if first || v < minVal {
			minVal = v
			first = false
		}
	}
	if anyOverride {
		return minVal, "global_min_override"
	}
	return minVal, "global_min_default"
}

func (s *Server) capabilityProfileView(mode string) capabilityProfileView {
	mode = normalizeCapabilityMode(mode)
	ov := s.loadCapabilityOverrides()[mode]
	view := capabilityProfileView{
		Features:       map[string]bool{},
		FeatureOrigins: map[string]string{},
		Limits:         map[string]int64{},
		LimitOrigins:   map[string]string{},
	}
	for _, f := range capabilityFeatureKeys {
		v, origin := s.capabilityFeatureValue(f, mode)
		view.Features[f] = v
		view.FeatureOrigins[f] = origin
	}
	for _, k := range capabilityLimitKeyList() {
		view.Limits[k] = capabilityLimitDefaults[k]
		view.LimitOrigins[k] = "default"
		if ov.Limits != nil {
			if p, ok := ov.Limits[k]; ok && p != nil {
				view.Limits[k] = *p
				view.LimitOrigins[k] = "override"
			}
		}
	}
	// Global knobs have one effective value (min across modes); report that
	// exact effective value in every profile so GET never advertises a per-mode
	// limit that differs from what runtime applies.
	for _, k := range capabilityGlobalLimitKeys {
		v, origin := s.capabilityGlobalMinLimitValue(k)
		view.Limits[k] = v
		view.LimitOrigins[k] = origin
	}
	return view
}

func capabilityLimitKeyList() []string {
	out := make([]string, 0, len(capabilityLimitDefaults))
	for k := range capabilityLimitDefaults {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// applyCapabilityHooks wires capability limits into package-level runtime knobs
// that are not server-bound (agent/evidence/db). Called at server start and after
// every capability update.
func (s *Server) applyCapabilityHooks() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	maxAcrossModes := s.capabilityGlobalLimitValue
	// Global package knobs are mode-blind; use the max across all mode profiles
	// so an override in any profile takes effect coherently (per-mode toolchain/
	// deep-dive values stay mode-specific where callers know the mode).
	maxTurns := maxAcrossModes(CapLimitDeepDiveMaxTurns)
	maxDur := maxAcrossModes(CapLimitDeepDiveMaxDuration)
	agent.SetDeepDiveHardLimits(int(maxTurns), time.Duration(maxDur)*time.Second)
	plannerBytes, _ := s.capabilityGlobalMinLimitValue(CapLimitCampaignPlannerBytes)
	workerBytes, _ := s.capabilityGlobalMinLimitValue(CapLimitCampaignWorkerBytes)
	agent.SetCampaignContextLimits(int(plannerBytes), int(workerBytes))
	// Per-mode knobs are resolved at point of use by the task engagement mode.
	agent.SetConfinedFileLimitResolver(func(mode string) int64 {
		return s.capabilityLimitValue(CapLimitConfinedFileBytes, normalizeCapabilityMode(mode))
	})
	agent.SetSandboxMaxTimeoutResolver(func(mode string) time.Duration {
		return time.Duration(s.capabilityLimitValue(CapLimitSandboxMaxTimeout, normalizeCapabilityMode(mode))) * time.Second
	})
	autoBindCap, _ := s.capabilityGlobalMinLimitValue(CapLimitAutoBindCap)
	autoBindPrefilter, _ := s.capabilityGlobalMinLimitValue(CapLimitAutoBindPrefilter)
	evidence.SetAutoBindLimits(int(autoBindCap), int(autoBindPrefilter))
	attachmentMax, _ := s.capabilityGlobalMinLimitValue(CapLimitAttachmentMaxBytes)
	attachmentTotal, _ := s.capabilityGlobalMinLimitValue(CapLimitAttachmentTotalBytes)
	evidence.SetAttachmentLimits(attachmentMax, attachmentTotal)
	reportTemplateMax, _ := s.capabilityGlobalMinLimitValue(CapLimitReportTemplateMaxBytes)
	reportRenderMax, _ := s.capabilityGlobalMinLimitValue(CapLimitReportRenderMaxBytes)
	report.SetTemplateLimits(int(reportTemplateMax), int(reportRenderMax))
	db.SetDefaultRedTeamBudget(db.RedTeamBudget{
		MaxActions:    s.capabilityLimitInt(CapLimitRedteamMaxActions, db.EngagementModeRedteam),
		MaxTechniques: s.capabilityLimitInt(CapLimitRedteamMaxTechniques, db.EngagementModeRedteam),
		MaxFindings:   s.capabilityLimitInt(CapLimitRedteamMaxFindings, db.EngagementModeRedteam),
	})
}

func (s *Server) clearCapabilityFeatureOverrides(features ...string) {
	if s == nil || s.m == nil || s.m.pg == nil || len(features) == 0 {
		return
	}
	s.capabilityMu.Lock()
	defer s.capabilityMu.Unlock()
	ov := s.loadCapabilityOverrides()
	changed := false
	for mode, p := range ov {
		if p.Features == nil {
			continue
		}
		for _, f := range features {
			if _, ok := p.Features[f]; ok {
				delete(p.Features, f)
				changed = true
			}
		}
		if len(p.Features) == 0 {
			p.Features = nil
		}
		if len(p.Features) == 0 && len(p.Limits) == 0 {
			delete(ov, mode)
		} else {
			ov[mode] = p
		}
	}
	if changed {
		if err := s.saveCapabilityOverrides(ov); err != nil {
			log.Printf("[capabilities] clear feature overrides failed: %v", err)
			return
		}
		s.applyCapabilityHooks()
	}
}

func (s *Server) capabilityResponse() map[string]any {
	ov := s.loadCapabilityOverrides()
	rawOv := map[string]any{}
	for mode, p := range ov {
		rawOv[mode] = p
	}
	profiles := map[string]capabilityProfileView{}
	for _, mode := range []string{db.EngagementModeBounty, db.EngagementModePentest, db.EngagementModeRedteam} {
		profiles[mode] = s.capabilityProfileView(mode)
	}
	globalLimits := map[string]int64{}
	globalOrigins := map[string]string{}
	for _, k := range capabilityGlobalLimitKeys {
		v, origin := s.capabilityGlobalMinLimitValue(k)
		globalLimits[k] = v
		globalOrigins[k] = origin
	}
	return map[string]any{
		"profiles":             profiles,
		"global_limits":        globalLimits,
		"global_limit_origins": globalOrigins,
		"prerequisites":        s.capabilityPrerequisites(),
		"overrides":            rawOv,
		"audit":                s.listCapabilityAudit(20),
		"budget_estimates":     s.budgetEstimatesResponse(context.Background()),
		"updated_at":           time.Now().UTC(),
	}
}

func (s *Server) listCapabilityAudit(limit int) []capabilityAuditEntry {
	out := []capabilityAuditEntry{}
	if s == nil || s.m == nil || s.m.pg == nil {
		return out
	}
	if limit <= 0 || limit > 200 {
		limit = 20
	}
	rows, err := s.m.pg.QueryContext(context.Background(), `SELECT id, actor, action, detail, created_at FROM capability_audit ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var e capabilityAuditEntry
		if err := rows.Scan(&e.ID, &e.Actor, &e.Action, &e.Detail, &e.CreatedAt); err != nil {
			continue
		}
		out = append(out, e)
	}
	return out
}

func (s *Server) recordCapabilityAudit(actor, action string, detail any) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	raw, _ := json.Marshal(detail)
	if _, err := s.m.pg.ExecContext(context.Background(), `INSERT INTO capability_audit(actor, action, detail) VALUES ($1,$2,$3::jsonb)`, actor, action, string(raw)); err != nil {
		log.Printf("[capabilities] audit insert failed: %v", err)
	}
}

func (s *Server) getCapabilities(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.capabilityResponse())
}

type capabilityPutRequest struct {
	Reset    bool                                 `json:"reset,omitempty"`
	Profiles map[string]capabilityProfileOverride `json:"profiles,omitempty"`
}

func validateCapabilityOverride(ov capabilityProfileOverride) error {
	for f := range ov.Features {
		known := false
		for _, k := range capabilityFeatureKeys {
			if f == k {
				known = true
				break
			}
		}
		if !known {
			return errors.New("unknown capability feature: " + f)
		}
	}
	for k, p := range ov.Limits {
		bounds, ok := capabilityLimitBounds[k]
		if !ok {
			return errors.New("unknown capability limit: " + k)
		}
		if p == nil {
			continue
		}
		if *p < bounds[0] || *p > bounds[1] {
			return errors.New("capability limit out of range: " + k)
		}
	}
	return nil
}

func mergeCapabilityOverride(dst capabilityProfileOverride, src capabilityProfileOverride) capabilityProfileOverride {
	if len(src.Features) > 0 {
		if dst.Features == nil {
			dst.Features = map[string]*bool{}
		}
		for k, v := range src.Features {
			if v == nil {
				delete(dst.Features, k)
				continue
			}
			cp := *v
			dst.Features[k] = &cp
		}
	}
	if len(src.Limits) > 0 {
		if dst.Limits == nil {
			dst.Limits = map[string]*int64{}
		}
		for k, v := range src.Limits {
			if v == nil {
				delete(dst.Limits, k)
				continue
			}
			cp := *v
			dst.Limits[k] = &cp
		}
	}
	return dst
}

func (s *Server) putCapabilities(w http.ResponseWriter, r *http.Request) {
	s.capabilityMu.Lock()
	defer s.capabilityMu.Unlock()
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req capabilityPutRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		if errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, "invalid capabilities payload")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ov := s.loadCapabilityOverrides()
	detail := map[string]any{}
	if req.Reset {
		ov = capabilityProfilesOverride{}
		detail["reset"] = true
	}
	for rawMode, patch := range req.Profiles {
		mode := normalizeCapabilityMode(rawMode)
		if err := validateCapabilityOverride(patch); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if patch.Features != nil {
			for f, p := range patch.Features {
				if p == nil || !*p {
					continue
				}
				if isSandboxUnsupportedCapability(f) {
					writeErr(w, http.StatusBadRequest, "interactive shell/background tasks are unavailable in the per-run sandbox")
					return
				}
				if f == CapFeatureRawSockets && mode == db.EngagementModeBounty {
					writeErr(w, http.StatusBadRequest, "raw sockets are not allowed in bounty proxy-only mode")
					return
				}
				if f == CapFeatureNetworkSessions && mode == db.EngagementModeBounty {
					writeErr(w, http.StatusBadRequest, "network sessions are not allowed in bounty proxy-only mode")
					return
				}
			}
		}
		merged := mergeCapabilityOverride(ov[mode], patch)
		if len(merged.Features) == 0 && len(merged.Limits) == 0 {
			delete(ov, mode)
		} else {
			ov[mode] = merged
		}
		detail[mode] = patch
	}
	if err := s.saveCapabilityOverrides(ov); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.applyCapabilityHooks()
	actor := "admin"
	if p := apiTokenFromContext(r.Context()); p != nil {
		actor = "api-token:" + p.Name
	}
	s.recordCapabilityAudit(actor, "update", detail)
	resp := s.capabilityResponse()
	resp["ok"] = true
	writeJSON(w, http.StatusOK, resp)
}
