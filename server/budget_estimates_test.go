package server

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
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

func TestP13BudgetTelemetryAggregationAndEstimator(t *testing.T) {
	f := newP4Fixture(t)
	pg := f.pg
	if err := pg.EnsureLLMUsageTable(); err != nil {
		t.Fatalf("ensure llm_usage: %v", err)
	}
	suffix := time.Now().UnixNano()
	worker := fmt.Sprintf("p13-telemetry-worker-%d", suffix)
	taskKey := fmt.Sprintf("p13-telemetry-task-%d", suffix)
	if _, err := pg.Exec(`DELETE FROM llm_usage WHERE worker=$1 OR task_id=$2`, worker, taskKey); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM llm_usage WHERE worker=$1 OR task_id=$2`, worker, taskKey)
	})
	base, err := pg.BudgetTelemetry(context.Background())
	if err != nil {
		t.Fatalf("baseline telemetry: %v", err)
	}
	if _, err := pg.Exec(`
INSERT INTO llm_usage(task_id, worker, model, profile_name, latency_ms, input_tokens, output_tokens, cache_read, cache_write, status)
VALUES ($1,$2,'m','p',1000,100000,5000,80000,0,'ok'),
       ($1,$2,'m','p',3000,200000,10000,160000,0,'ok')`, taskKey, worker); err != nil {
		t.Fatal(err)
	}
	after, err := pg.BudgetTelemetry(context.Background())
	if err != nil {
		t.Fatalf("telemetry after insert: %v", err)
	}
	if after.Calls-base.Calls < 2 || after.TotalTokens-base.TotalTokens < 555000 {
		t.Fatalf("telemetry delta wrong (concurrent rows possible): calls=%d tokens=%d", after.Calls-base.Calls, after.TotalTokens-base.TotalTokens)
	}
	if after.P50TaskTokens < 0 || after.P90TaskTokens < after.P50TaskTokens || after.P90TaskTokens < 555000 {
		t.Fatalf("P50/P90 task tokens invalid: p50=%v p90=%v", after.P50TaskTokens, after.P90TaskTokens)
	}
	var got *db.LLMWorkerUsage
	for i := range after.ByWorker {
		if after.ByWorker[i].Worker == worker {
			got = &after.ByWorker[i]
			break
		}
	}
	if got == nil || got.Calls != 2 || got.InputTokens != 300000 || got.OutputTokens != 15000 || got.CacheReadTokens != 240000 {
		t.Fatalf("by_worker row wrong: %+v", got)
	}
	if got.AvgTokensPerCall != 277500 {
		t.Fatalf("avg tokens/call=%v want 277500", got.AvgTokensPerCall)
	}

	resp := f.s.budgetEstimatesResponse(context.Background())
	if resp == nil || resp.Telemetry == nil || resp.Telemetry.Calls < after.Calls {
		t.Fatalf("estimator telemetry not wired: %+v", resp)
	}
	if resp.Baseline["source"] != "llm_usage_with_generous_floors" {
		t.Fatalf("baseline source=%v want llm_usage_with_generous_floors", resp.Baseline["source"])
	}
	gotFloor := resp.Baseline["input_tokens_per_call"].(int64)
	if gotFloor < 32768 {
		t.Fatalf("estimator input floor below generous minimum: %v", resp.Baseline)
	}
	if resp.Telemetry == nil || resp.Telemetry.Calls <= 0 {
		t.Fatalf("estimator telemetry missing: %+v", resp.Telemetry)
	}
	promptAvg := (resp.Telemetry.InputTokens + resp.Telemetry.CacheReadTokens + resp.Telemetry.CacheWriteTokens) / resp.Telemetry.Calls
	wantFloor := int64(32768)
	if promptAvg > wantFloor {
		wantFloor = promptAvg
	}
	if gotFloor != wantFloor {
		t.Fatalf("estimator input floor=%d want %d (prompt tokens include cache; telemetry=%+v)", gotFloor, wantFloor, resp.Telemetry)
	}
}
