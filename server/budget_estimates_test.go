package server

import (
	"context"
	"net/http"
	"testing"
)

func TestBudgetEstimatesDefaultUnlimitedAndP13Calibration(t *testing.T) {
	s := &Server{}
	resp := s.budgetEstimatesResponse(context.Background())
	if resp == nil {
		t.Fatal("nil budget estimates response")
	}
	if resp.DefaultPreset.CampaignMaxTokens != 0 || resp.DefaultPreset.TaskMaxTokens != 0 ||
		resp.DefaultPreset.TaskTimeSeconds != 0 || resp.DefaultPreset.MaxCostUSD != 0 {
		t.Fatalf("default preset must be unlimited/all-zero, got %+v", resp.DefaultPreset)
	}
	if resp.DefaultPreset.PricingRequired {
		t.Fatalf("default preset must not require pricing: %+v", resp.DefaultPreset)
	}
	cal := resp.CalibrationPreset
	if cal.CampaignMaxTokens != 1_000_000_000 || cal.TaskMaxTokens != 100_000_000 ||
		cal.TaskTimeSeconds != 10_800 || cal.DeepDiveMaxTokens != 50_000_000 ||
		cal.DeepDiveTimeSeconds != 7_200 || cal.MaxCostUSD != 0 || cal.PricingRequired {
		t.Fatalf("unexpected P13 calibration preset: %+v", cal)
	}
	for _, mode := range []string{"bounty", "pentest", "redteam"} {
		m, ok := resp.Modes[mode]
		if !ok {
			t.Fatalf("missing mode estimate %q", mode)
		}
		if m.EstimatedTokensPerTask <= 0 || m.EstimatedCallsPerTask <= 0 {
			t.Fatalf("mode %q has non-positive estimate: %+v", mode, m)
		}
		if m.Preset.CampaignMaxTokens < cal.CampaignMaxTokens || m.Preset.TaskMaxTokens < cal.TaskMaxTokens {
			t.Fatalf("mode %q generous preset below calibration guard: %+v", mode, m.Preset)
		}
		if m.Preset.MaxCostUSD != 0 || m.Preset.PricingRequired {
			t.Fatalf("mode %q preset must not require USD pricing: %+v", mode, m.Preset)
		}
	}
	if resp.Telemetry == nil || resp.Telemetry.Source != "llm_usage" {
		t.Fatalf("expected llm_usage telemetry source, got %+v", resp.Telemetry)
	}
}

func TestBudgetEstimatesEndpointAndCapabilities(t *testing.T) {
	f := newP4Fixture(t)
	jwt, err := signJWT(f.s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	rec, out := p8Do(t, f, http.MethodGet, "/api/budget/estimates", nil, jwt)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/budget/estimates status=%d body=%s", rec.Code, rec.Body.String())
	}
	modes, ok := out["modes"].(map[string]any)
	if !ok || len(modes) != 3 {
		t.Fatalf("missing modes in budget estimates: %v", out)
	}
	cal, ok := out["calibration_preset"].(map[string]any)
	if !ok {
		t.Fatalf("missing calibration_preset: %v", out)
	}
	if cal["campaign_max_tokens"].(float64) != 1_000_000_000 ||
		cal["task_max_tokens"].(float64) != 100_000_000 ||
		cal["task_time_seconds"].(float64) != 10_800 {
		t.Fatalf("unexpected endpoint calibration preset: %v", cal)
	}

	recCap, capOut := p8Do(t, f, http.MethodGet, "/api/capabilities", nil, jwt)
	if recCap.Code != http.StatusOK {
		t.Fatalf("GET /api/capabilities status=%d body=%s", recCap.Code, recCap.Body.String())
	}
	be, ok := capOut["budget_estimates"].(map[string]any)
	if !ok || be["calibration_preset"] == nil {
		t.Fatalf("capabilities missing budget_estimates: %v", capOut["budget_estimates"])
	}
}

func TestBudgetEstimatesAPITokenReadScope(t *testing.T) {
	scope, ok := apiTokenScopeForRequest(http.MethodGet, "/api/budget/estimates")
	if !ok || scope != "read" {
		t.Fatalf("GET /api/budget/estimates scope=%q ok=%v, want read/true", scope, ok)
	}
	if _, ok := apiTokenScopeForRequest(http.MethodPut, "/api/budget/estimates"); ok {
		t.Fatal("PUT /api/budget/estimates must not be exposed to API tokens")
	}
}
