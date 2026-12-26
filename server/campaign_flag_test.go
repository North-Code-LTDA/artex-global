package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestCampaignFlagFailClosedWithoutDB verifies the zero-value Server defaults
// to campaign_enabled=false and returns 404 {"error":"not found"} before
// touching the database.
func TestCampaignFlagFailClosedWithoutDB(t *testing.T) {
	t.Parallel()

	s := &Server{}
	if s.campaignEnabled() {
		t.Fatal("default Server must have campaignEnabled() == false")
	}
	s.initCampaignFlag()
	if s.campaignEnabled() {
		t.Fatal("initCampaignFlag without DB must fail closed (false)")
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/programs", nil)
	if s.requireCampaignEnabled(rec, req) {
		t.Fatal("requireCampaignEnabled must return false when flag is disabled")
	}
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d, want 404", rec.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body["error"] != "not found" {
		t.Fatalf("error=%q, want %q", body["error"], "not found")
	}
}

// TestCampaignFlagSettingsAndRouteGating verifies CA-02:
//   - GET /api/settings exposes campaign_enabled=false by default;
//   - all campaign routes return 404 when disabled (and 401 without JWT);
//   - PUT /api/settings toggles campaign_enabled, persists it, updates the
//     in-memory cache without disturbing other settings, and reloads on boot.
func TestCampaignFlagSettingsAndRouteGating(t *testing.T) {
	m, err := NewManager(testTempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	prev, hadPrev, _ := m.pg.GetSetting(settingCampaignEnabled)
	prevLLMRec := m.LLMRecordEnabled()
	defer func() {
		if hadPrev {
			_ = m.pg.SetSetting(settingCampaignEnabled, prev)
		} else {
			_, _ = m.pg.Exec(`DELETE FROM settings WHERE key = $1`, settingCampaignEnabled)
		}
		_ = m.SetLLMRecordEnabled(prevLLMRec)
	}()
	_, _ = m.pg.Exec(`DELETE FROM settings WHERE key = $1`, settingCampaignEnabled)

	s := New(context.Background(), m, testTempDir(t), testTempDir(t), testTempDir(t))
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	do := func(method, path string, body any, withAuth bool) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		if withAuth {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Default is false in cache and GET /api/settings.
	if s.campaignEnabled() {
		t.Fatal("fresh boot without setting must have campaign_enabled=false")
	}
	rec := do(http.MethodGet, "/api/settings", nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/settings status=%d body=%s", rec.Code, rec.Body.String())
	}
	var settings map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &settings); err != nil {
		t.Fatal(err)
	}
	val, exists := settings["campaign_enabled"]
	if !exists || val != false {
		t.Fatalf("GET /api/settings campaign_enabled=%v (exists=%v), want false", val, exists)
	}

	// Unauthenticated requests to new routes get 401.
	if r := do(http.MethodGet, "/api/programs", nil, false); r.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/programs status=%d, want 401", r.Code)
	}

	// Every new campaign route returns 404 {"error":"not found"} while disabled.
	gatedRoutes := [][2]string{
		{http.MethodGet, "/api/programs"},
		{http.MethodPost, "/api/programs"},
		{http.MethodGet, "/api/programs/1"},
		{http.MethodPatch, "/api/programs/1"},
		{http.MethodDelete, "/api/programs/1"},
		{http.MethodGet, "/api/programs/1/policies"},
		{http.MethodPost, "/api/programs/1/policies"},
		{http.MethodGet, "/api/policies/1"},
		{http.MethodPatch, "/api/policies/1"},
		{http.MethodDelete, "/api/policies/1"},
		{http.MethodGet, "/api/campaigns"},
		{http.MethodPost, "/api/campaigns"},
		{http.MethodGet, "/api/campaigns/1"},
		{http.MethodPatch, "/api/campaigns/1"},
		{http.MethodDelete, "/api/campaigns/1"},
		{http.MethodGet, "/api/campaigns/1/usage"},
	}
	for _, rt := range gatedRoutes {
		r := do(rt[0], rt[1], map[string]any{"bad": "ignored"}, true)
		if r.Code != http.StatusNotFound {
			t.Fatalf("%s %s while flag off: status=%d body=%s, want 404", rt[0], rt[1], r.Code, r.Body.String())
		}
		var errBody map[string]string
		if err := json.Unmarshal(r.Body.Bytes(), &errBody); err != nil || errBody["error"] != "not found" {
			t.Fatalf("%s %s while flag off: body=%s, want {\"error\":\"not found\"}", rt[0], rt[1], r.Body.String())
		}
	}

	// Invalid type for campaign_enabled returns 400 and leaves flag false.
	if r := do(http.MethodPut, "/api/settings", map[string]any{"campaign_enabled": "yes"}, true); r.Code != http.StatusBadRequest {
		t.Fatalf("invalid campaign_enabled type: status=%d, want 400", r.Code)
	}
	if s.campaignEnabled() {
		t.Fatal("failed PUT must not enable flag")
	}

	// Enable via PUT /api/settings alongside another setting.
	rec = do(http.MethodPut, "/api/settings", map[string]any{
		"campaign_enabled": true,
		"llm_record":       !prevLLMRec,
	}, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings enable status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !s.campaignEnabled() {
		t.Fatal("campaignEnabled() should be true immediately after PUT")
	}
	if !m.pg.GetBool(settingCampaignEnabled, false) {
		t.Fatal("campaign_enabled should be persisted as true in settings table")
	}
	if m.LLMRecordEnabled() != !prevLLMRec {
		t.Fatal("co-submitted llm_record setting was not preserved")
	}

	// Routes are now live (200 OK for list endpoints).
	if r := do(http.MethodGet, "/api/programs", nil, true); r.Code != http.StatusOK {
		t.Fatalf("GET /api/programs while flag on: status=%d body=%s", r.Code, r.Body.String())
	}
	if r := do(http.MethodGet, "/api/campaigns", nil, true); r.Code != http.StatusOK {
		t.Fatalf("GET /api/campaigns while flag on: status=%d body=%s", r.Code, r.Body.String())
	}

	// A newly booted Server loads campaign_enabled=true from DB.
	s2 := New(context.Background(), m, testTempDir(t), testTempDir(t), testTempDir(t))
	if !s2.campaignEnabled() {
		t.Fatal("restarted Server must load persisted campaign_enabled=true")
	}

	// Disable via PUT /api/settings -> routes return 404 again.
	rec = do(http.MethodPut, "/api/settings", map[string]any{"campaign_enabled": false}, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings disable status=%d body=%s", rec.Code, rec.Body.String())
	}
	if s.campaignEnabled() || m.pg.GetBool(settingCampaignEnabled, true) {
		t.Fatal("campaign_enabled should be false in cache and DB after disable")
	}
	if r := do(http.MethodGet, "/api/programs", nil, true); r.Code != http.StatusNotFound {
		t.Fatalf("GET /api/programs after disable: status=%d, want 404", r.Code)
	}
}
