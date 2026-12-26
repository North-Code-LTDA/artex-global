package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// TestPromptModeAPIValidationAndAuthNoDB validates mode parsing, malformed JSON
// handling, JWT enforcement, and catalog compatibility of all built-in bounty
// defaults without requiring PostgreSQL.
func TestPromptModeAPIValidationAndAuthNoDB(t *testing.T) {
	t.Parallel()

	// Verify all built-in bounty defaults pass server template validation against
	// each agent's catalog vars + global runtime vars.
	catalogs := map[string][]db.PromptVar{
		"goals":   {{Name: "EngagementDescription", Example: "desc", Source: "exploration"}},
		"planner": {{Name: "Goal", Example: "goal", Source: "exploration"}, {Name: "AssetSummary", Example: "domain:1", Source: "distilled"}},
		"worker":  {{Name: "ProxyAddr", Example: "127.0.0.1:8788", Source: "runtime"}, {Name: "WorkerName", Example: "work#1", Source: "runtime"}},
	}
	for key, modes := range agent.BuiltinPromptModeSeeds() {
		for mode, tmpl := range modes {
			if bad := validateTemplate(tmpl, withGlobalVars(catalogs[key])); bad != "" {
				t.Fatalf("builtin %s/%s template failed validateTemplate: %s", key, mode, bad)
			}
		}
	}

	s := &Server{
		m:      &Manager{}, // pg == nil
		jwtKey: []byte("test-jwt-secret-key-for-prompt-mode-tests"),
	}
	h := s.Handler()
	hash, herr := s.readPassHash()
	if herr != nil {
		t.Fatalf("readPassHash: %v", herr)
	}
	tok, err := signJWT(s.signingKey(hash))
	if err != nil {
		t.Fatalf("signJWT: %v", err)
	}

	// Unauthenticated requests must be rejected with 401 on every prompt route.
	unauthCases := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/agents/planner/prompts?engagement_mode=bounty", ""},
		{http.MethodPut, "/api/agents/planner/prompt", `{"template":"x","engagement_mode":"bounty"}`},
		{http.MethodPost, "/api/agents/planner/prompt/reset", `{"engagement_mode":"bounty"}`},
		{http.MethodPost, "/api/agents/planner/prompt/preview", `{"engagement_mode":"bounty"}`},
	}
	for _, tc := range unauthCases {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauth %s %s: status=%d, want 401", tc.method, tc.path, rec.Code)
		}
	}

	// Authenticated requests with invalid engagement_mode or bad JSON must return 400.
	badCases := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"list invalid mode", http.MethodGet, "/api/agents/planner/prompts?engagement_mode=invalid", ""},
		{"save invalid mode", http.MethodPut, "/api/agents/planner/prompt", `{"template":"ok","engagement_mode":"invalid"}`},
		{"save bad json", http.MethodPut, "/api/agents/planner/prompt", `{bad`},
		{"reset invalid mode", http.MethodPost, "/api/agents/planner/prompt/reset", `{"engagement_mode":"invalid"}`},
		{"reset bad json", http.MethodPost, "/api/agents/planner/prompt/reset", `{bad`},
		{"preview invalid mode", http.MethodPost, "/api/agents/planner/prompt/preview", `{"engagement_mode":"invalid"}`},
		{"preview bad json", http.MethodPost, "/api/agents/planner/prompt/preview", `{bad`},
	}
	for _, tc := range badCases {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status=%d body=%s, want 400", tc.name, rec.Code, rec.Body.String())
		}
	}
	// P9: engagement_mode=redteam is accepted as an alias of the shared pentest
	// prompt storage (DB modes stay pentest/bounty). With no DB configured the
	// handler reaches the DB guard (503) instead of rejecting the mode (400).
	redteamCases := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/agents/planner/prompts?engagement_mode=redteam", ""},
		{http.MethodPut, "/api/agents/planner/prompt", `{"template":"ok","engagement_mode":"redteam"}`},
		{http.MethodPost, "/api/agents/planner/prompt/reset", `{"engagement_mode":"redteam"}`},
		{http.MethodPost, "/api/agents/planner/prompt/preview", `{"engagement_mode":"redteam"}`},
	}
	for _, tc := range redteamCases {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusBadRequest {
			t.Fatalf("redteam alias %s %s rejected as 400: %s", tc.method, tc.path, rec.Body.String())
		}
	}
}

// TestCampaignPromptModeAPIIntegration exercises seeding, PromptModeOverride
// wiring, mode-scoped listing/saving/resetting/previewing, isolation between
// pentest and bounty, and JWT enforcement against a real PostgreSQL instance.
func TestCampaignPromptModeAPIIntegration(t *testing.T) {
	m, err := NewManager(testTempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	prevOverride := agent.PromptOverride
	prevModeOverride := agent.PromptModeOverride
	t.Cleanup(func() {
		agent.PromptOverride = prevOverride
		agent.PromptModeOverride = prevModeOverride
	})

	td := testTempDir(t)
	s := New(context.Background(), m, td, td, td)
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("signJWT: %v", err)
	}

	// Capture initial state of planner/goals/worker prompts so we leave the shared DB clean.
	plannerAg, err := m.pg.GetAgentByKey("planner")
	if err != nil || plannerAg == nil {
		t.Fatalf("planner agent missing: %v", err)
	}
	goalsAg, err := m.pg.GetAgentByKey("goals")
	if err != nil || goalsAg == nil {
		t.Fatalf("goals agent missing: %v", err)
	}
	workerAg, err := m.pg.GetAgentByKey("worker")
	if err != nil || workerAg == nil {
		t.Fatalf("worker agent missing: %v", err)
	}
	mainAg, err := m.pg.GetAgentByKey("mainagent")
	if err != nil || mainAg == nil {
		t.Fatalf("mainagent missing: %v", err)
	}

	origPlannerPentest, _ := m.pg.CurrentPromptForMode(plannerAg.ID, db.EngagementModePentest)
	origPlannerBounty, _ := m.pg.CurrentPromptForMode(plannerAg.ID, db.EngagementModeBounty)
	t.Cleanup(func() {
		if origPlannerPentest != "" {
			_, _ = m.pg.SavePromptForMode(plannerAg.ID, db.EngagementModePentest, origPlannerPentest, "restore test", "test")
		}
		if origPlannerBounty != "" {
			_, _ = m.pg.SavePromptForMode(plannerAg.ID, db.EngagementModeBounty, origPlannerBounty, "restore test", "test")
		}
	})

	do := func(method, path string, body any) (int, map[string]any) {
		t.Helper()
		var req *http.Request
		if body != nil {
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatalf("marshal body: %v", err)
			}
			req = httptest.NewRequest(method, path, bytes.NewReader(raw))
		} else {
			req = httptest.NewRequest(method, path, nil)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	// 1. Boot seeding: goals, planner, worker all have seeded bounty prompts; mainagent does not.
	for key, ag := range map[string]*db.Agent{"goals": goalsAg, "planner": plannerAg, "worker": workerAg} {
		cur, err := m.pg.CurrentPromptForMode(ag.ID, db.EngagementModeBounty)
		if err != nil || cur == "" {
			t.Fatalf("expected seeded bounty prompt for %s, got (%q, %v)", key, cur, err)
		}
		if agent.PromptModeOverride == nil {
			t.Fatalf("server.New did not wire agent.PromptModeOverride")
		}
		wired, ok := agent.PromptModeOverride(key, db.EngagementModeBounty)
		if !ok || wired != cur {
			t.Fatalf("PromptModeOverride(%s, bounty) = (%q, %v), want %q", key, wired, ok, cur)
		}
	}
	if cur, err := m.pg.CurrentPromptForMode(mainAg.ID, db.EngagementModeBounty); err != nil || cur != "" {
		t.Fatalf("mainagent should not have seeded bounty prompt, got (%q, %v)", cur, err)
	}

	// 2. GET /api/agents/{key} preserves legacy fields and includes additive prompt_modes + bounty_prompt_supported.
	code, detail := do(http.MethodGet, "/api/agents/planner", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/agents/planner: %d (%v)", code, detail)
	}
	if supported, _ := detail["bounty_prompt_supported"].(bool); !supported {
		t.Fatalf("planner bounty_prompt_supported=%v, want true", detail["bounty_prompt_supported"])
	}
	if pm, ok := detail["prompt_modes"].(map[string]any); !ok || pm["pentest"] == nil || pm["bounty"] == nil {
		t.Fatalf("planner prompt_modes missing pentest/bounty: %v", detail["prompt_modes"])
	}

	code, mainDetail := do(http.MethodGet, "/api/agents/mainagent", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/agents/mainagent: %d (%v)", code, mainDetail)
	}
	if supported, _ := mainDetail["bounty_prompt_supported"].(bool); supported {
		t.Fatalf("mainagent bounty_prompt_supported=%v, want false", mainDetail["bounty_prompt_supported"])
	}

	// 3. Save a custom pentest prompt, then save a custom bounty prompt, and verify strict isolation.
	code, out := do(http.MethodPut, "/api/agents/planner/prompt", map[string]any{
		"template": "PENTEST-CUSTOM {{.Goal}}",
		"note":     "pentest edit",
	})
	if code != http.StatusOK || out["engagement_mode"] != db.EngagementModePentest {
		t.Fatalf("PUT pentest prompt: %d %v", code, out)
	}
	var pentestCurID int64
	if err := m.pg.QueryRow(`SELECT current_prompt_id FROM agents WHERE id=$1`, plannerAg.ID).Scan(&pentestCurID); err != nil {
		t.Fatalf("read planner current_prompt_id: %v", err)
	}

	// Invalid template var in bounty mode -> 400.
	code, out = do(http.MethodPut, "/api/agents/planner/prompt", map[string]any{
		"template":        "BOUNTY-BAD {{.NotAllowed}}",
		"engagement_mode": db.EngagementModeBounty,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("PUT bounty bad var: status=%d (%v), want 400", code, out)
	}

	// Valid bounty save -> 200, updates bounty only, leaves pentest & agents.current_prompt_id untouched.
	code, out = do(http.MethodPut, "/api/agents/planner/prompt", map[string]any{
		"template":        "BOUNTY-CUSTOM {{.Goal}}",
		"note":            "bounty edit",
		"engagement_mode": db.EngagementModeBounty,
	})
	if code != http.StatusOK || out["engagement_mode"] != db.EngagementModeBounty {
		t.Fatalf("PUT bounty prompt: %d %v", code, out)
	}
	bountySavedVer := int(out["version"].(float64))

	var afterBountyCurID int64
	if err := m.pg.QueryRow(`SELECT current_prompt_id FROM agents WHERE id=$1`, plannerAg.ID).Scan(&afterBountyCurID); err != nil {
		t.Fatalf("read planner current_prompt_id after bounty save: %v", err)
	}
	if afterBountyCurID != pentestCurID {
		t.Fatalf("bounty save modified agents.current_prompt_id: %d -> %d", pentestCurID, afterBountyCurID)
	}
	if got, ok := agent.PromptModeOverride("planner", db.EngagementModeBounty); !ok || got != "BOUNTY-CUSTOM {{.Goal}}" {
		t.Fatalf("PromptModeOverride after bounty save = (%q, %v)", got, ok)
	}
	if got, ok := agent.PromptOverride("planner"); !ok || got != "PENTEST-CUSTOM {{.Goal}}" {
		t.Fatalf("PromptOverride after bounty save = (%q, %v)", got, ok)
	}

	// Re-running seedPrompts must NOT overwrite either user override.
	seedPrompts(m.pg)
	if got, _ := m.pg.CurrentPromptForMode(plannerAg.ID, db.EngagementModePentest); got != "PENTEST-CUSTOM {{.Goal}}" {
		t.Fatalf("seedPrompts clobbered pentest override: %q", got)
	}
	if got, _ := m.pg.CurrentPromptForMode(plannerAg.ID, db.EngagementModeBounty); got != "BOUNTY-CUSTOM {{.Goal}}" {
		t.Fatalf("seedPrompts clobbered bounty override: %q", got)
	}

	// 4. GET /api/agents/{key}/prompts lists versions per mode (default pentest).
	code, out = do(http.MethodGet, "/api/agents/planner/prompts", nil)
	if code != http.StatusOK || out["engagement_mode"] != db.EngagementModePentest {
		t.Fatalf("GET prompts default: %d %v", code, out)
	}
	if vers, _ := out["versions"].([]any); len(vers) == 0 || vers[0].(map[string]any)["template_text"] != "PENTEST-CUSTOM {{.Goal}}" {
		t.Fatalf("GET prompts default latest mismatch: %v", out["versions"])
	}

	code, out = do(http.MethodGet, "/api/agents/planner/prompts?engagement_mode=bounty", nil)
	if code != http.StatusOK || out["engagement_mode"] != db.EngagementModeBounty {
		t.Fatalf("GET prompts bounty: %d %v", code, out)
	}
	bountyVersBeforePreview := len(out["versions"].([]any))
	if vers := out["versions"].([]any); vers[0].(map[string]any)["template_text"] != "BOUNTY-CUSTOM {{.Goal}}" {
		t.Fatalf("GET prompts bounty latest mismatch: %v", vers[0])
	}

	// 5. POST /api/agents/{key}/prompt/preview renders current bounty prompt when template empty,
	// renders draft template with sample, falls back to pentest on mainagent bounty, and never saves.
	code, out = do(http.MethodPost, "/api/agents/planner/prompt/preview", map[string]any{
		"engagement_mode": db.EngagementModeBounty,
		"sample":          map[string]string{"Goal": "PREVIEW-GOAL"},
	})
	if code != http.StatusOK || out["rendered"] != "BOUNTY-CUSTOM PREVIEW-GOAL" || out["engagement_mode"] != db.EngagementModeBounty {
		t.Fatalf("POST preview bounty current: %d %v", code, out)
	}

	code, out = do(http.MethodPost, "/api/agents/planner/prompt/preview", map[string]any{
		"template":        "DRAFT {{.Goal}}",
		"engagement_mode": db.EngagementModeBounty,
		"sample":          map[string]string{"Goal": "SAMPLE-X"},
	})
	if code != http.StatusOK || out["rendered"] != "DRAFT SAMPLE-X" {
		t.Fatalf("POST preview draft: %d %v", code, out)
	}

	// Preview on mainagent with mode=bounty and empty template falls back to pentest prompt.
	code, out = do(http.MethodPost, "/api/agents/mainagent/prompt/preview", map[string]any{
		"engagement_mode": db.EngagementModeBounty,
		"sample":          map[string]string{"Goal": "MAIN-GOAL"},
	})
	if code != http.StatusOK {
		t.Fatalf("POST preview mainagent bounty fallback: %d %v", code, out)
	}
	if rendered, _ := out["rendered"].(string); !strings.Contains(rendered, "MAIN-GOAL") {
		t.Fatalf("POST preview mainagent bounty did not fall back to pentest prompt: %v", out)
	}

	// Confirm preview did not save any versions.
	code, out = do(http.MethodGet, "/api/agents/planner/prompts?engagement_mode=bounty", nil)
	if code != http.StatusOK || len(out["versions"].([]any)) != bountyVersBeforePreview {
		t.Fatalf("preview mutated bounty version count: got %d, want %d", len(out["versions"].([]any)), bountyVersBeforePreview)
	}

	// 6. POST /api/agents/{key}/prompt/reset restores bounty default without touching pentest.
	code, out = do(http.MethodPost, "/api/agents/planner/prompt/reset", map[string]any{
		"engagement_mode": db.EngagementModeBounty,
	})
	if code != http.StatusOK || out["engagement_mode"] != db.EngagementModeBounty {
		t.Fatalf("POST reset bounty: %d %v", code, out)
	}
	if int(out["version"].(float64)) != bountySavedVer+1 {
		t.Fatalf("reset bounty version=%v, want %d", out["version"], bountySavedVer+1)
	}
	wantBountyDef, _ := agent.BuiltinPromptForMode("planner", db.EngagementModeBounty)
	if cur, _ := m.pg.CurrentPromptForMode(plannerAg.ID, db.EngagementModeBounty); cur != wantBountyDef {
		t.Fatalf("planner bounty prompt after reset does not match builtin bounty default")
	}
	if cur, _ := m.pg.CurrentPromptForMode(plannerAg.ID, db.EngagementModePentest); cur != "PENTEST-CUSTOM {{.Goal}}" {
		t.Fatalf("bounty reset mutated pentest prompt: got %q", cur)
	}
	if err := m.pg.QueryRow(`SELECT current_prompt_id FROM agents WHERE id=$1`, plannerAg.ID).Scan(&afterBountyCurID); err != nil {
		t.Fatalf("read planner current_prompt_id after bounty reset: %v", err)
	}
	if afterBountyCurID != pentestCurID {
		t.Fatalf("bounty reset modified agents.current_prompt_id: %d -> %d", pentestCurID, afterBountyCurID)
	}

	// Reset bounty on an agent without a bounty default (mainagent) -> 400.
	code, out = do(http.MethodPost, "/api/agents/mainagent/prompt/reset", map[string]any{
		"engagement_mode": db.EngagementModeBounty,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("POST reset bounty on mainagent: status=%d (%v), want 400", code, out)
	}

	// Reset pentest with empty body defaults to pentest and restores pentest default while keeping bounty intact.
	req := httptest.NewRequest(http.MethodPost, "/api/agents/planner/prompt/reset", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST reset default empty body: %d %s", rec.Code, rec.Body.String())
	}
	wantPentestDef, _ := agent.BuiltinPromptForMode("planner", db.EngagementModePentest)
	if cur, _ := m.pg.CurrentPromptForMode(plannerAg.ID, db.EngagementModePentest); cur != wantPentestDef {
		t.Fatalf("planner pentest prompt after reset does not match builtin pentest default")
	}
	if cur, _ := m.pg.CurrentPromptForMode(plannerAg.ID, db.EngagementModeBounty); cur != wantBountyDef {
		t.Fatalf("pentest reset altered bounty prompt")
	}
}
