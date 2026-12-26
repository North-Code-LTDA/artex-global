package server

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/db"
)

// P13 calibration guard (explicit preset, never a default hard cap).
const (
	budgetInputFloor  int64 = 32768
	budgetOutputFloor int64 = 3072

	p13CalibrationTotalTokens    int64 = 1_000_000_000
	p13CalibrationTaskTokens     int64 = 100_000_000
	p13CalibrationTaskSeconds    int64 = 10_800 // 3h
	p13CalibrationDeepDiveTokens int64 = 50_000_000
	p13CalibrationDeepDiveSecs   int64 = 7_200 // 2h
)

// budgetCapPreset mirrors a campaign/task/default-task budget preset. Zero
// values mean "no hard cap" (unlimited); pricing/USD cap stay empty/zero unless
// the operator explicitly provides real rates.
type budgetCapPreset struct {
	Name                string  `json:"name"`
	CampaignMaxTokens   int64   `json:"campaign_max_tokens"`
	TaskMaxTokens       int64   `json:"task_max_tokens"`
	TaskTimeSeconds     int64   `json:"task_time_seconds"`
	DeepDiveMaxTokens   int64   `json:"deep_dive_max_tokens,omitempty"`
	DeepDiveTimeSeconds int64   `json:"deep_dive_time_seconds,omitempty"`
	MaxCostUSD          float64 `json:"max_cost_usd"`
	PricingRequired     bool    `json:"pricing_required"`
	PricingEmptyAllowed bool    `json:"pricing_empty_allowed"`
	Note                string  `json:"note"`
}

type budgetModeEstimate struct {
	Mode                   string           `json:"mode"`
	EnabledFeatures        map[string]bool  `json:"enabled_features"`
	EstimatedCallsPerTask  int64            `json:"estimated_calls_per_task"`
	EstimatedTokensPerTask int64            `json:"estimated_tokens_per_task"`
	ByRoleTokens           map[string]int64 `json:"by_role_tokens"`
	FeatureTokenDeltas     map[string]int64 `json:"feature_token_deltas"`
	Preset                 budgetCapPreset  `json:"preset"`
}

type budgetEstimatesResponse struct {
	Formula           string                        `json:"formula"`
	Policy            string                        `json:"policy"`
	Provider          string                        `json:"provider"`
	DefaultPreset     budgetCapPreset               `json:"default_preset"`
	CalibrationPreset budgetCapPreset               `json:"calibration_preset"`
	Baseline          map[string]any                `json:"baseline"`
	Telemetry         *db.BudgetTelemetry           `json:"telemetry"`
	Modes             map[string]budgetModeEstimate `json:"modes"`
	Assumptions       []string                      `json:"assumptions"`
}

func roundUpBudget(v, step int64) int64 {
	if v <= 0 {
		return 0
	}
	if step <= 0 {
		return v
	}
	return ((v + step - 1) / step) * step
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func (s *Server) budgetEstimatesResponse(ctx context.Context) *budgetEstimatesResponse {
	if ctx == nil {
		ctx = context.Background()
	}
	telemetry := &db.BudgetTelemetry{Source: "llm_usage", ByWorker: []db.LLMWorkerUsage{}, UpdatedAt: time.Now().UTC()}
	if s != nil && s.m != nil && s.m.pg != nil {
		if t, err := s.m.pg.BudgetTelemetry(ctx); err == nil && t != nil {
			telemetry = t
		} else if err != nil {
			telemetry.Error = "telemetry query failed; using conservative fallback assumptions"
		}
	}
	inputPerCall, outputPerCall := budgetInputFloor, budgetOutputFloor
	source := "fallback_conservative"
	if telemetry.Calls > 0 {
		// Cache-read/write tokens are prompt tokens from the provider's point of
		// view (BudgetGuard settles all four buckets), so include them in the
		// per-call input average.
		promptTokens := telemetry.InputTokens + telemetry.CacheReadTokens + telemetry.CacheWriteTokens
		avgIn := promptTokens / telemetry.Calls
		avgOut := telemetry.OutputTokens / telemetry.Calls
		if avgIn > inputPerCall {
			inputPerCall = avgIn
		}
		if avgOut > outputPerCall {
			outputPerCall = avgOut
		}
		source = "llm_usage_with_generous_floors"
	}
	tokensPerCall := inputPerCall + outputPerCall

	defaultPreset := budgetCapPreset{
		Name:                "unlimited",
		MaxCostUSD:          0,
		PricingRequired:     false,
		PricingEmptyAllowed: true,
		Note:                "Default: no hard caps (all zero/empty = unlimited). No USD cap or pricing required; budgets are set only when the operator defines them.",
	}
	calibrationPreset := budgetCapPreset{
		Name:                "p13-calibration",
		CampaignMaxTokens:   p13CalibrationTotalTokens,
		TaskMaxTokens:       p13CalibrationTaskTokens,
		TaskTimeSeconds:     p13CalibrationTaskSeconds,
		DeepDiveMaxTokens:   p13CalibrationDeepDiveTokens,
		DeepDiveTimeSeconds: p13CalibrationDeepDiveSecs,
		MaxCostUSD:          0,
		PricingRequired:     false,
		PricingEmptyAllowed: true,
		Note:                "Explicit P13 evaluation preset: 1B total tokens, 100M tokens/3h per task/run, deep-dive reference 50M tokens/2h (task time configurable; 50M is a monitoring reference, not a separate token counter); no USD cap/pricing; stop and ask for authorization if 1B is insufficient.",
	}

	baseCalls := map[string]int64{
		"planner":      18, // 6 rounds x 3 calls
		"worker":       64, // 8 intents x 8 calls
		"verification": 8,
		"reporter":     2,
		"other":        4,
	}
	featureCalls := map[string]map[string]int64{
		"recon_ingest":         {"worker": 4},
		"toolchain":            {"worker": 16},
		"active_tools":         {"worker": 8},
		"finding_verification": {"verification": 8},
		"non_proxy_tools":      {"worker": 4},
		"web_search":           {"worker": 6},
		"mcp_tools":            {"worker": 8},
		"raw_sockets":          {"worker": 4},
		"network_sessions":     {"worker": 4},
	}
	modeMultipliers := map[string]float64{
		db.EngagementModeBounty:  1.00,
		db.EngagementModePentest: 1.15,
		db.EngagementModeRedteam: 1.25,
	}
	floatTokens := func(calls int64, mult float64) int64 {
		if calls <= 0 {
			return 0
		}
		return int64(math.Round(float64(calls) * float64(tokensPerCall) * mult))
	}

	ovSnapshot := s.loadCapabilityOverrides()
	prereqSnapshot := s.capabilityPrerequisites()
	modes := map[string]budgetModeEstimate{}
	for _, mode := range []string{db.EngagementModeBounty, db.EngagementModePentest, db.EngagementModeRedteam} {
		mult := modeMultipliers[mode]
		if mult <= 0 {
			mult = 1
		}
		enabled := map[string]bool{}
		for _, f := range capabilityFeatureKeys {
			v, _ := s.capabilityFeatureValueSnapshot(f, mode, ovSnapshot, prereqSnapshot)
			enabled[f] = v
		}
		byRole := map[string]int64{}
		roleCalls := map[string]int64{}
		for role, calls := range baseCalls {
			roleCalls[role] += calls
		}
		deltas := map[string]int64{}
		for feature, roleMap := range featureCalls {
			var calls int64
			for role, c := range roleMap {
				calls += c
				if enabled[feature] {
					roleCalls[role] += c
				}
			}
			deltas[feature] = floatTokens(calls, mult)
		}
		// Deep-dive uses the configured default turns (generous, configurable)
		// as the number of LLM turns; disabled or unsupported modes contribute 0.
		deepDiveTurns := int64(0)
		if enabled[CapFeatureDeepDive] && !isSandboxUnsupportedCapability(CapFeatureDeepDive) {
			deepDiveTurns = s.capabilityLimitValue(CapLimitDeepDiveDefaultTurns, mode)
			if deepDiveTurns < 1 {
				deepDiveTurns = 1
			}
			roleCalls["deep_dive"] += deepDiveTurns
		}
		deltas[CapFeatureDeepDive] = floatTokens(deepDiveTurns, mult)
		var totalCalls, totalTokens int64
		for role, calls := range roleCalls {
			tok := floatTokens(calls, mult)
			byRole[role] = tok
			totalCalls += calls
			totalTokens += tok
		}
		taskTokens := maxInt64(p13CalibrationTaskTokens, roundUpBudget(totalTokens*10, 10_000_000))
		campaignTokens := maxInt64(p13CalibrationTotalTokens, roundUpBudget(totalTokens*30, 100_000_000))
		modes[mode] = budgetModeEstimate{
			Mode: mode, EnabledFeatures: enabled,
			EstimatedCallsPerTask: totalCalls, EstimatedTokensPerTask: totalTokens,
			ByRoleTokens: byRole, FeatureTokenDeltas: deltas,
			Preset: budgetCapPreset{
				Name:                "generous-" + mode,
				CampaignMaxTokens:   campaignTokens,
				TaskMaxTokens:       taskTokens,
				TaskTimeSeconds:     p13CalibrationTaskSeconds,
				DeepDiveMaxTokens:   p13CalibrationDeepDiveTokens,
				DeepDiveTimeSeconds: p13CalibrationDeepDiveSecs,
				MaxCostUSD:          0,
				PricingRequired:     false,
				PricingEmptyAllowed: true,
				Note:                "Informational generous preset (>=10x estimated tokens/task, at least P13 calibration); budgets remain optional and operator-defined.",
			},
		}
	}

	providerName := "Active LLM profile (configured in DB; never hardcoded in the estimator)"
	if s != nil && s.m != nil && s.m.pg != nil {
		if p, err := s.m.pg.ActiveProfile(); err == nil && p != nil && p.Name != "" {
			providerName = p.Name
			if p.Model != "" {
				providerName += " / " + p.Model
			}
		}
	}
	return &budgetEstimatesResponse{
		Formula:           fmt.Sprintf("tokens_task ~= (base_role_calls + sum(feature_calls for enabled features) + deep_dive_default_turns) * tokens_per_call * mode_multiplier; tokens_per_call = max(%d, (input+cache_read+cache_write)/calls) + max(%d, output/calls); campaign/task caps are applied only when >0 (0 = unlimited).", budgetInputFloor, budgetOutputFloor),
		Policy:            "Budgets are optional and configurable. All-zero/empty campaign/task caps mean unlimited; max_cost_usd/pricing may stay empty (no USD cap). Hard caps only restrict when the operator sets positive values; the P13 calibration preset is an explicit evaluation guard, not a default. Monitor real provider consumption in the provider panel.",
		Provider:          providerName,
		DefaultPreset:     defaultPreset,
		CalibrationPreset: calibrationPreset,
		Baseline: map[string]any{
			"input_tokens_per_call":  inputPerCall,
			"output_tokens_per_call": outputPerCall,
			"tokens_per_call":        tokensPerCall,
			"source":                 source,
			"telemetry_calls":        telemetry.Calls,
			"telemetry_tasks":        telemetry.Tasks,
		},
		Telemetry: telemetry,
		Modes:     modes,
		Assumptions: []string{
			"planner: 6 rounds x 3 calls/round (18 calls); worker: 8 intents x 8 calls (64); verification: 8 calls; reporter: 2; goals/compaction/other: 4; estimated_calls_per_task is not multiplied by mode_multiplier (the multiplier applies to tokens).",
			"Feature deltas (calls/task): recon_ingest +4 worker; toolchain +16 worker; active_tools +8 worker; finding_verification +8 verification; non_proxy_tools +4 worker; web_search +6 worker; mcp_tools +8 worker; raw_sockets +4 worker; network_sessions +4 worker; deep_dive = deep_dive_default_turns configured for the mode.",
			"Mode multipliers: bounty 1.00, pentest 1.15, redteam 1.25.",
			"Fallback floors are deliberately generous when telemetry is empty or small: 32768 prompt (input + cache_read + cache_write) + 3072 output tokens/call; telemetry averages include cache tokens in prompt tokens.",
			"Estimates are planning guidance; actual usage is recorded in llm_usage and enforced only by operator-configured budget caps.",
		},
	}
}

func (s *Server) getBudgetEstimates(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.budgetEstimatesResponse(r.Context()))
}
