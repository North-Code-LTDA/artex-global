package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/evidence"
)

func p8SaveCapabilitySetting(t *testing.T, f *p4Fixture) func() {
	t.Helper()
	prev, had, _ := f.pg.GetSetting(settingCapabilityProfiles)
	var maxAudit int64
	_ = f.pg.QueryRow(`SELECT COALESCE(MAX(id),0) FROM capability_audit`).Scan(&maxAudit)
	return func() {
		if had {
			_ = f.pg.SetSetting(settingCapabilityProfiles, prev)
		} else {
			_, _ = f.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingCapabilityProfiles)
		}
		f.s.applyCapabilityHooks()
		_, _ = f.pg.Exec(`DELETE FROM capability_audit WHERE id > $1`, maxAudit)
	}
}

func p8Do(t *testing.T, f *p4Fixture, method, path string, body any, token string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(rec, req)
	var out map[string]any
	if rec.Body.Len() > 0 {
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
	}
	return rec, out
}

func TestP8CapabilitiesProfilesAdminAPIOverridesAuditAndLimits(t *testing.T) {
	f := newP4Fixture(t)
	restore := p8SaveCapabilitySetting(t, f)
	t.Cleanup(restore)
	_, _ = f.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingCapabilityProfiles)
	f.s.applyCapabilityHooks()

	token, err := signJWT(f.s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	// Admin JWT required.
	if rec, _ := p8Do(t, f, http.MethodGet, "/api/capabilities", nil, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/capabilities without auth status=%d", rec.Code)
	}
	if rec, _ := p8Do(t, f, http.MethodPut, "/api/capabilities", map[string]any{"reset": true}, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("PUT /api/capabilities without auth status=%d", rec.Code)
	}
	rec, out := p8Do(t, f, http.MethodGet, "/api/capabilities", nil, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/capabilities status=%d body=%s", rec.Code, rec.Body.String())
	}
	profiles := out["profiles"].(map[string]any)
	bounty := profiles["bounty"].(map[string]any)
	bountyFeatures := bounty["features"].(map[string]any)
	bountyOrigins := bounty["feature_origins"].(map[string]any)
	for _, feat := range []string{"deep_dive", "recon_ingest", "toolchain", "active_tools", "finding_verification", "non_proxy_tools", "web_search", "mcp_tools"} {
		if bountyFeatures[feat] != true || bountyOrigins[feat] != "default" {
			t.Fatalf("bounty feature %s default wrong: %v origin=%v", feat, bountyFeatures[feat], bountyOrigins[feat])
		}
	}
	for _, blocked := range []string{"interactive_shell", "background_tasks"} {
		if bountyFeatures[blocked] != false || !strings.Contains(fmt.Sprint(bountyOrigins[blocked]), "unsupported_in_sandbox") {
			t.Fatalf("bounty sandbox-unsupported feature %s exposed: %v origin=%v", blocked, bountyFeatures[blocked], bountyOrigins[blocked])
		}
	}
	if bountyFeatures["raw_sockets"] != false || !strings.Contains(fmt.Sprint(bountyOrigins["raw_sockets"]), "bounty_proxy_only") {
		t.Fatalf("bounty raw_sockets must be proxy-only/off: %v origin=%v", bountyFeatures["raw_sockets"], bountyOrigins["raw_sockets"])
	}
	for _, mode := range []string{"pentest", "redteam"} {
		m := profiles[mode].(map[string]any)
		feats := m["features"].(map[string]any)
		origins := m["feature_origins"].(map[string]any)
		for _, feat := range []string{"non_proxy_tools", "web_search", "mcp_tools", "toolchain", "active_tools"} {
			if feats[feat] != true {
				t.Fatalf("%s feature %s must be unlocked: %v", mode, feat, feats[feat])
			}
		}
		for _, blocked := range []string{"interactive_shell", "background_tasks"} {
			if feats[blocked] != false || !strings.Contains(fmt.Sprint(origins[blocked]), "unsupported_in_sandbox") {
				t.Fatalf("%s sandbox-unsupported feature %s must be off: %v origin=%v", mode, blocked, feats[blocked], origins[blocked])
			}
		}
		if feats["raw_sockets"] != false || !strings.Contains(fmt.Sprint(origins["raw_sockets"]), "explicit_roes_opt_in") {
			t.Fatalf("%s raw_sockets must default off with explicit opt-in: %v origin=%v", mode, feats["raw_sockets"], origins["raw_sockets"])
		}
	}
	limits := bounty["limits"].(map[string]any)
	if limits["deep_dive_max_turns"] != float64(320) || limits["toolchain_default_timeout_sec"] != float64(300) ||
		limits["toolchain_max_timeout_sec"] != float64(1800) || limits["toolchain_dns_rate_limit"] != float64(20) ||
		limits["toolchain_max_output_bytes"] != float64(16<<20) || limits["campaign_planner_context_bytes"] != float64(24000) ||
		limits["auto_bind_max_per_finding"] != float64(25) || limits["redteam_max_actions"] != float64(500) ||
		limits["confined_file_max_bytes"] != float64(64<<20) {
		t.Fatalf("unexpected default limits: %v", limits)
	}
	// Validation errors.
	if rec, _ := p8Do(t, f, http.MethodPut, "/api/capabilities", map[string]any{
		"profiles": map[string]any{"bounty": map[string]any{"features": map[string]any{"nope": true}}},
	}, token); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown feature should 400, got %d", rec.Code)
	}
	if rec, _ := p8Do(t, f, http.MethodPut, "/api/capabilities", map[string]any{
		"profiles": map[string]any{"bounty": map[string]any{"features": map[string]any{"interactive_shell": true}}},
	}, token); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "sandbox") {
		t.Fatalf("bounty interactive shell unlock should 400 (unsupported in sandbox): %d %s", rec.Code, rec.Body.String())
	}
	if rec, _ := p8Do(t, f, http.MethodPut, "/api/capabilities", map[string]any{
		"profiles": map[string]any{"bounty": map[string]any{"limits": map[string]any{"toolchain_max_output_bytes": 1}}},
	}, token); rec.Code != http.StatusBadRequest {
		t.Fatalf("out-of-range limit should 400, got %d", rec.Code)
	}

	// Explicit operator overrides + audit.
	rec, out = p8Do(t, f, http.MethodPut, "/api/capabilities", map[string]any{
		"profiles": map[string]any{
			"bounty": map[string]any{
				"features": map[string]any{"deep_dive": false},
				"limits": map[string]any{
					"deep_dive_max_turns":              600,
					"deep_dive_max_duration_sec":       7200,
					"toolchain_default_timeout_sec":    600,
					"toolchain_max_timeout_sec":        1500,
					"toolchain_sqlmap_max_timeout_sec": 900,
					"toolchain_dns_rate_limit":         7,
					"toolchain_max_depth":              4,
					"toolchain_max_output_bytes":       65536,
					"campaign_planner_context_bytes":   30000,
					"campaign_worker_context_bytes":    20000,
					"auto_bind_max_per_finding":        40,
					"auto_bind_prefilter_limit":        15000,
					"confined_file_max_bytes":          96 << 20,
					"sandbox_max_timeout_sec":          2400,
				},
			},
			"pentest": map[string]any{
				"limits": map[string]any{
					"campaign_planner_context_bytes": 30000,
					"campaign_worker_context_bytes":  20000,
					"auto_bind_max_per_finding":      40,
					"auto_bind_prefilter_limit":      15000,
				},
			},
			"redteam": map[string]any{
				"limits": map[string]any{
					"redteam_max_actions":            777,
					"redteam_max_techniques":         333,
					"redteam_max_findings":           111,
					"campaign_planner_context_bytes": 30000,
					"campaign_worker_context_bytes":  20000,
					"auto_bind_max_per_finding":      40,
					"auto_bind_prefilter_limit":      15000,
				},
			},
		},
	}, token)
	if rec.Code != http.StatusOK || out["ok"] != true {
		t.Fatalf("PUT /api/capabilities failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, out = p8Do(t, f, http.MethodGet, "/api/capabilities", nil, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET after PUT status=%d", rec.Code)
	}
	bounty = out["profiles"].(map[string]any)["bounty"].(map[string]any)
	if bounty["features"].(map[string]any)["deep_dive"] != false || bounty["feature_origins"].(map[string]any)["deep_dive"] != "override" {
		t.Fatalf("override not exposed: %v", bounty)
	}
	if bounty["limits"].(map[string]any)["toolchain_dns_rate_limit"] != float64(7) || bounty["limit_origins"].(map[string]any)["toolchain_dns_rate_limit"] != "override" {
		t.Fatalf("limit override not exposed: %v", bounty)
	}
	// Other modes do not inherit the bounty override.
	pentest := out["profiles"].(map[string]any)["pentest"].(map[string]any)
	if pentest["features"].(map[string]any)["deep_dive"] != true || pentest["features"].(map[string]any)["non_proxy_tools"] != true {
		t.Fatalf("pentest inherited bounty overrides: %v", pentest)
	}
	// Audit entry persisted and exposed.
	audit, _ := out["audit"].([]any)
	if len(audit) == 0 || audit[0].(map[string]any)["action"] != "update" {
		t.Fatalf("capability update not audited: %v", out["audit"])
	}
	var auditCount int
	if err := f.pg.QueryRow(`SELECT count(*) FROM capability_audit WHERE action='update'`).Scan(&auditCount); err != nil || auditCount == 0 {
		t.Fatalf("capability_audit row missing: %d err=%v", auditCount, err)
	}
	// Runtime hooks reflect effective values.
	if f.s.capabilityFeatureEnabled("deep_dive", db.EngagementModeBounty) {
		t.Fatal("deep_dive override false not effective for bounty")
	}
	if !f.s.capabilityFeatureEnabled("deep_dive", db.EngagementModePentest) {
		t.Fatal("deep_dive must stay enabled for pentest")
	}
	if f.s.settingsPayload()["deep_dive_enabled"] != false {
		t.Fatalf("settings payload must reflect effective deep_dive=false: %v", f.s.settingsPayload()["deep_dive_enabled"])
	}
	if got := f.s.capabilityLimitInt(CapLimitToolchainDNSRate, db.EngagementModeBounty); got != 7 {
		t.Fatalf("toolchain dns limit=%d", got)
	}
	policy := agent.DefaultDeepDivePolicy(f.s.capabilityFeatureEnabled("deep_dive", "bounty"))
	policy.DefaultTurns = f.s.capabilityLimitInt(CapLimitDeepDiveDefaultTurns, "bounty")
	policy.MaxTurns = f.s.capabilityLimitInt(CapLimitDeepDiveMaxTurns, "bounty")
	policy.DefaultDuration = time.Duration(f.s.capabilityLimitValue(CapLimitDeepDiveDefaultDuration, "bounty")) * time.Second
	policy.MaxDuration = time.Duration(f.s.capabilityLimitValue(CapLimitDeepDiveMaxDuration, "bounty")) * time.Second
	policy = policy.Normalized()
	if policy.MaxTurns != 600 || policy.MaxDuration != 7200*time.Second {
		t.Fatalf("deep dive profile limits not effective: %+v", policy)
	}
	// The agent normalizer keeps the configured profile cap as the upper bound
	// when requested values exceed it (simulating task_llm policy construction).
	if got := (agent.DeepDivePolicy{Enabled: true, MaxTurns: 600, MaxDuration: 7200 * time.Second}).Normalized(); got.MaxTurns != 600 || got.MaxDuration != 7200*time.Second {
		t.Fatalf("deep dive policy did not keep profile caps: %+v", got)
	}
	if agent.CampaignPlannerContextMaxBytes != 30000 || agent.CampaignWorkerContextMaxBytes != 20000 {
		t.Fatalf("campaign context limits not updated: %d/%d", agent.CampaignPlannerContextMaxBytes, agent.CampaignWorkerContextMaxBytes)
	}
	if evidence.MaxAutoBindPerFinding != 40 || evidence.AutoBindPrefilterLimit != 15000 {
		t.Fatalf("auto-bind limits not updated: %d/%d", evidence.MaxAutoBindPerFinding, evidence.AutoBindPrefilterLimit)
	}
	if agent.ConfinedFileLimitForMode(db.EngagementModeBounty) != 96<<20 ||
		agent.ConfinedFileLimitForMode(db.EngagementModePentest) != 64<<20 {
		t.Fatalf("per-mode confined file limits wrong: bounty=%d pentest=%d",
			agent.ConfinedFileLimitForMode(db.EngagementModeBounty), agent.ConfinedFileLimitForMode(db.EngagementModePentest))
	}
	if agent.SandboxMaxTimeoutForMode(db.EngagementModeBounty) != 2400*time.Second ||
		agent.SandboxMaxTimeoutForMode(db.EngagementModeRedteam) != 1800*time.Second {
		t.Fatalf("per-mode sandbox timeout wrong: bounty=%v redteam=%v",
			agent.SandboxMaxTimeoutForMode(db.EngagementModeBounty), agent.SandboxMaxTimeoutForMode(db.EngagementModeRedteam))
	}
	// Redteam default budget from redteam profile override.
	rtTask, err := f.m.CreateTaskWithOptions("p8 cap redteam", "goal", db.TaskCreateOptions{EngagementMode: db.EngagementModeRedteam})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(rtTask.ID, DeleteTaskOptions{}) })
	rtID, _ := parseTaskID(rtTask.ID)
	plan, err := f.pg.EnsureRedTeamPlan(rtID)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Budget.MaxActions != 777 || plan.Budget.MaxTechniques != 333 || plan.Budget.MaxFindings != 111 {
		t.Fatalf("redteam default budget override not applied: %+v", plan.Budget)
	}
	// Reset returns to defaults and removes overrides.
	rec, out = p8Do(t, f, http.MethodPut, "/api/capabilities", map[string]any{"reset": true}, token)
	if rec.Code != http.StatusOK || out["ok"] != true {
		t.Fatalf("reset capabilities failed: %d %s", rec.Code, rec.Body.String())
	}
	if f.s.capabilityFeatureEnabled("deep_dive", db.EngagementModeBounty) != true {
		t.Fatal("reset did not restore deep_dive default")
	}
	if f.s.capabilityLimitInt(CapLimitToolchainDNSRate, db.EngagementModeBounty) != 20 {
		t.Fatal("reset did not restore default limits")
	}
}

func TestP8ToolchainProfileCapsAndModeScopeBoundary(t *testing.T) {
	f := newP4Fixture(t)
	restore := p8SaveCapabilitySetting(t, f)
	t.Cleanup(restore)
	_, _ = f.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingCapabilityProfiles)
	f.s.applyCapabilityHooks()
	_ = f.pg.SetBool(settingBountyToolchainEnabled, true)
	_ = f.pg.SetBool(settingBountyActiveToolsEnabled, true)
	_ = f.pg.SetSetting(settingBountyPassiveDatasources, "crtsh")
	token, err := f.s.toolTokenFor(f.taskID, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Default rate limit is generous (20, not the old fixed 5).
	_, out := f.toolRequest(t, f.s.toolchainAuthorize, map[string]any{"task_id": f.taskID, "tool": "dnsx", "target": f.host}, token)
	if out["allowed"] != true || out["rate_limit"] != float64(20) {
		t.Fatalf("default dnsx authorize wrong: %v", out)
	}
	if got := f.s.toolchainTimeoutSeconds(db.EngagementModeBounty, "httpx", 0); got != 300 {
		t.Fatalf("default timeout=%d want 300", got)
	}
	if got := f.s.toolchainTimeoutSeconds(db.EngagementModeBounty, "httpx", 9999); got != 1800 {
		t.Fatalf("max timeout=%d want 1800", got)
	}
	if got := f.s.toolchainTimeoutSeconds(db.EngagementModeBounty, "sqlmap", 9999); got != 1200 {
		t.Fatalf("sqlmap max timeout=%d want 1200", got)
	}
	// Configure profile limits and verify runtime reads them.
	jwt, _ := signJWT(f.s.jwtKey)
	rec, _ := p8Do(t, f, http.MethodPut, "/api/capabilities", map[string]any{
		"profiles": map[string]any{"bounty": map[string]any{"limits": map[string]any{
			"toolchain_default_timeout_sec":    600,
			"toolchain_max_timeout_sec":        1500,
			"toolchain_sqlmap_max_timeout_sec": 900,
			"toolchain_dns_rate_limit":         7,
			"toolchain_max_depth":              4,
			"toolchain_max_output_bytes":       65536,
			"toolchain_stderr_max_bytes":       32768,
		}}},
	}, jwt)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT caps: %d %s", rec.Code, rec.Body.String())
	}
	_, out = f.toolRequest(t, f.s.toolchainAuthorize, map[string]any{"task_id": f.taskID, "tool": "dnsx", "target": f.host}, token)
	if out["allowed"] != true || out["rate_limit"] != float64(7) {
		t.Fatalf("override dnsx authorize wrong: %v", out)
	}
	if got := f.s.toolchainTimeoutSeconds(db.EngagementModeBounty, "httpx", 0); got != 600 {
		t.Fatalf("override default timeout=%d", got)
	}
	if got := f.s.toolchainTimeoutSeconds(db.EngagementModeBounty, "httpx", 9999); got != 1500 {
		t.Fatalf("override max timeout=%d", got)
	}
	if got := f.s.toolchainTimeoutSeconds(db.EngagementModeBounty, "sqlmap", 9999); got != 900 {
		t.Fatalf("override sqlmap timeout=%d", got)
	}
	if got := f.s.toolchainTimeoutSeconds(db.EngagementModeBounty, "httpx", 1); got != 5 {
		t.Fatalf("min timeout=%d", got)
	}
	// Scope boundaries still enforced in authorize.
	if _, out := f.toolRequest(t, f.s.toolchainAuthorize, map[string]any{"task_id": f.taskID, "tool": "httpx", "target": "https://evil.example/"}, token); out["allowed"] != false {
		t.Fatalf("out-of-scope target allowed: %v", out)
	}
	// DNS rate/depth args read from profile; scope still checked.
	data, err := f.pg.LoadTaskEgressPolicy(f.taskID)
	if err != nil || data == nil {
		t.Fatalf("load policy: %v %v", data, err)
	}
	pol := egress.BuildPolicy(data, f.s.egressResolver)
	args, _, _, err := f.s.buildToolchainArgv(context.Background(), "dnsx", "dns", pol, toolchainExecRequest{TaskID: f.taskID, Record: "a"}, f.host, db.EngagementModeBounty, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !containsArgPair(args, "-rate-limit", "7") {
		t.Fatalf("dnsx args missing profile rate: %v", args)
	}
	args, _, _, err = f.s.buildToolchainArgv(context.Background(), "katana", "http", pol, toolchainExecRequest{TaskID: f.taskID, Depth: 99}, "https://"+f.host+"/x", db.EngagementModeBounty, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !containsArgPair(args, "-d", "4") {
		t.Fatalf("katana args missing profile depth cap: %v", args)
	}
	// Legacy explicit settings are bounty-scoped; pentest/redteam do not inherit them.
	_ = f.pg.SetBool(settingBountyToolchainEnabled, false)
	_ = f.pg.SetBool(settingBountyActiveToolsEnabled, false)
	if f.s.toolchainEnabledForMode(db.EngagementModeBounty) {
		t.Fatal("bounty toolchain explicit false ignored")
	}
	if !f.s.toolchainEnabledForMode(db.EngagementModePentest) || !f.s.toolchainEnabledForMode(db.EngagementModeRedteam) {
		t.Fatal("pentest/redteam inherited bounty toolchain restriction")
	}
	if !f.s.activeToolsEnabledForMode(db.EngagementModePentest) || !f.s.activeToolsEnabledForMode(db.EngagementModeRedteam) {
		t.Fatal("pentest/redteam inherited bounty active-tools restriction")
	}
	// Pentest toolchain still fails closed without an engagement policy/scope.
	ptTask, err := f.m.CreateTaskWithOptions("p8 pentest no policy", "goal", db.TaskCreateOptions{EngagementMode: db.EngagementModePentest})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(ptTask.ID, DeleteTaskOptions{}) })
	ptID, _ := parseTaskID(ptTask.ID)
	ptTok, _ := f.s.toolTokenFor(ptID, 0)
	if _, out := f.toolRequest(t, f.s.toolchainAuthorize, map[string]any{"task_id": ptID, "tool": "httpx", "target": "https://" + f.host + "/"}, ptTok); out["allowed"] != false {
		t.Fatalf("pentest toolchain bypassed missing policy/scope: %v", out)
	}
}

func containsArgPair(args []string, a, b string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == a && args[i+1] == b {
			return true
		}
	}
	return false
}

func TestP8FlagsDefaultOnExplicitOffPrerequisitesKillSwitch(t *testing.T) {
	f := newP4Fixture(t)
	// newP4Fixture deletes all legacy flags and sets campaign_enabled=true.
	payload := f.s.settingsPayload()
	for _, key := range []string{"deep_dive_enabled", "recon_ingest_enabled", "bounty_toolchain_enabled", "bounty_active_tools_enabled", "finding_verification_enabled"} {
		if payload[key] != true {
			t.Fatalf("%s must default true with campaign prerequisite: %v", key, payload[key])
		}
	}
	if _, ok := payload["capability_profiles"]; !ok {
		t.Fatal("settings payload must expose capability_profiles overrides")
	}
	// Explicit operator false via settings disables and persists.
	rec := httptest.NewRecorder()
	f.s.putSettings(rec, p4JSONRequest(t, http.MethodPut, "/api/settings", map[string]any{
		"deep_dive_enabled":            false,
		"recon_ingest_enabled":         false,
		"bounty_toolchain_enabled":     false,
		"bounty_active_tools_enabled":  false,
		"finding_verification_enabled": false,
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("putSettings false: %d %s", rec.Code, rec.Body.String())
	}
	payload = f.s.settingsPayload()
	for _, key := range []string{"deep_dive_enabled", "recon_ingest_enabled", "bounty_toolchain_enabled", "bounty_active_tools_enabled", "finding_verification_enabled"} {
		if payload[key] != false {
			t.Fatalf("%s explicit false not effective: %v", key, payload[key])
		}
	}
	// Reset settings to missing; prerequisite campaign=false disables campaign features but not deep dive.
	for _, key := range []string{"deep_dive_enabled", "recon_ingest_enabled", "bounty_toolchain_enabled", "bounty_active_tools_enabled", "finding_verification_enabled"} {
		_, _ = f.pg.Exec(`DELETE FROM settings WHERE key=$1`, key)
	}
	if err := f.s.setCampaignEnabled(false); err != nil {
		t.Fatal(err)
	}
	payload = f.s.settingsPayload()
	if payload["deep_dive_enabled"] != true {
		t.Fatalf("deep_dive default should stay true: %v", payload["deep_dive_enabled"])
	}
	for _, key := range []string{"recon_ingest_enabled", "bounty_toolchain_enabled", "bounty_active_tools_enabled", "finding_verification_enabled"} {
		if payload[key] != false {
			t.Fatalf("%s must be off without campaign prerequisite: %v", key, payload[key])
		}
	}
	if err := f.s.setCampaignEnabled(true); err != nil {
		t.Fatal(err)
	}
	// Kill switch disables toolchain/active (and egress features) but not deep dive.
	_ = f.pg.SetBool(settingEgressKillSwitch, true)
	t.Cleanup(func() { _ = f.pg.SetBool(settingEgressKillSwitch, false) })
	if f.s.bountyToolchainEnabledBool() || f.s.bountyActiveToolsEnabledBool() {
		t.Fatal("kill switch must disable toolchain/active tools")
	}
	if !f.s.deepDiveEnabledBool() {
		t.Fatal("kill switch must not disable deep dive")
	}
	for _, mode := range []string{db.EngagementModeBounty, db.EngagementModePentest, db.EngagementModeRedteam} {
		for _, feature := range []string{CapFeatureWebSearch, CapFeatureMCPTools, CapFeatureNonProxyTools, CapFeatureToolchain, CapFeatureActiveTools} {
			if f.s.capabilityFeatureEnabled(feature, mode) {
				t.Fatalf("kill switch must disable %s in mode %s", feature, mode)
			}
		}
	}
}

func TestP8ScannerAllowsBenignMentionsAndWrappers(t *testing.T) {
	benign := []string{
		`echo nuclei report`,
		`printf '%s\n' subfinder`,
		`grep -n nuclei notes.md`,
		`man httpx`,
		`which ffuf`,
		`ls /opt/artex-tools/bin`,
		`cat docs/nuclei.md`,
		`artex-bounty-tool httpx --target https://x`,
		`echo "sqlmap test"`,
	}
	for _, cmd := range benign {
		raw, _ := json.Marshal(map[string]string{"command": cmd})
		if name, blocked := bountyDirectToolchainInvocation("Bash", raw); blocked {
			t.Fatalf("benign command %q wrongly blocked as %s", cmd, name)
		}
	}
	dangerous := []string{
		`nuclei -u https://x`,
		`env -i nuclei -u https://x`,
		`/opt/artex-tools/bin/subfinder -d x`,
		`echo $ARTEX_TOOL_TOKEN`,
		`bash -c "ffuf -u https://x/FUZZ -w common.txt"`,
	}
	for _, cmd := range dangerous {
		raw, _ := json.Marshal(map[string]string{"command": cmd})
		if _, blocked := bountyDirectToolchainInvocation("Bash", raw); !blocked {
			t.Fatalf("dangerous command %q not blocked", cmd)
		}
	}
}
