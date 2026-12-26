package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"
)

func floatPtr(v float64) *float64 { return &v }
func intPtr(v int) *int           { return &v }
func int64Ptr(v int64) *int64     { return &v }
func boolPtr(v bool) *bool        { return &v }
func strPtr(v string) *string     { return &v }

// =====================================================================
// Pure unit tests (run without PostgreSQL)
// =====================================================================

func TestValidateCampaignBudget(t *testing.T) {
	t.Parallel()

	// Valid single-axis budgets.
	validCases := []Budget{
		{TimeSeconds: 3600},
		{MaxTokens: 100000},
		{MaxCostUSD: 10.5, Pricing: BudgetPricing{InputUSDPerMillion: 3.0}},
		{TimeSeconds: 1800, MaxTokens: 500000, MaxCostUSD: 25, Pricing: BudgetPricing{OutputUSDPerMillion: 15.0}},
		{}, // all-zero = unlimited (P13 optional budgets, no hardcoded caps)
	}
	for i, b := range validCases {
		if err := ValidateCampaignBudget(b); err != nil {
			t.Fatalf("case %d: unexpected error for valid budget %+v: %v", i, b, err)
		}
	}

	// Invalid budgets.
	invalidCases := []struct {
		name   string
		budget Budget
	}{
		{"negative time", Budget{TimeSeconds: -1, MaxTokens: 100}},
		{"excessive time", Budget{TimeSeconds: MaxCampaignDurationSecs + 1}},
		{"negative tokens", Budget{TimeSeconds: 60, MaxTokens: -5}},
		{"negative cost", Budget{TimeSeconds: 60, MaxCostUSD: -1}},
		{"nan cost", Budget{TimeSeconds: 60, MaxCostUSD: math.NaN()}},
		{"inf cost", Budget{TimeSeconds: 60, MaxCostUSD: math.Inf(1)}},
		{"cost without pricing", Budget{MaxCostUSD: 5.0}},
		{"negative pricing input", Budget{MaxCostUSD: 5.0, Pricing: BudgetPricing{InputUSDPerMillion: -1, OutputUSDPerMillion: 2}}},
		{"nan pricing", Budget{TimeSeconds: 60, Pricing: BudgetPricing{CacheReadUSDPerMillion: math.NaN()}}},
	}
	for _, tc := range invalidCases {
		err := ValidateCampaignBudget(tc.budget)
		if err == nil {
			t.Fatalf("%s: expected validation error, got nil", tc.name)
		}
		if !errors.Is(err, ErrValidation) {
			t.Fatalf("%s: expected ErrValidation, got %v", tc.name, err)
		}
	}

	// Strict JSON rejects max_requests anywhere in Budget or TaskBudget.
	var b Budget
	if err := json.Unmarshal([]byte(`{"time_seconds":60,"max_requests":100}`), &b); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for max_requests in Budget, got %v", err)
	}
	var tb TaskBudget
	if err := json.Unmarshal([]byte(`{"time_seconds":60,"max_requests":100}`), &tb); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for max_requests in TaskBudget, got %v", err)
	}
	if err := json.Unmarshal([]byte(`{"time_seconds":60,"pricing":{"input_usd_per_million":1}}`), &tb); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for pricing in TaskBudget, got %v", err)
	}
}

func TestTaskBudgetAndStagnationMerge(t *testing.T) {
	t.Parallel()

	base := TaskBudget{TimeSeconds: 1800, MaxTokens: 200000, MaxCostUSD: 5.0}
	// Nil patch preserves base.
	if got := MergeTaskBudget(base, nil); got != base {
		t.Fatalf("nil patch changed base: %+v", got)
	}
	// Explicit 0 removes task cap on that dimension while preserving others.
	got := MergeTaskBudget(base, &TaskBudgetPatch{
		TimeSeconds: int64Ptr(0),
		MaxTokens:   int64Ptr(50000),
	})
	if got.TimeSeconds != 0 || got.MaxTokens != 50000 || got.MaxCostUSD != 5.0 {
		t.Fatalf("unexpected merged task budget: %+v", got)
	}
	if err := ValidateTaskBudget(TaskBudget{}); err != nil {
		t.Fatalf("zero TaskBudget must be valid: %v", err)
	}
	if err := ValidateTaskBudget(TaskBudget{MaxTokens: -1}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for negative TaskBudget, got %v", err)
	}
	if err := ValidateTaskBudgetPatch(TaskBudgetPatch{MaxCostUSD: floatPtr(math.Inf(1))}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for Inf TaskBudgetPatch, got %v", err)
	}

	// Stagnation validation and merge.
	if err := ValidateStagnation(Stagnation{Enabled: false, WindowSeconds: 0}); err != nil {
		t.Fatalf("disabled stagnation should be valid: %v", err)
	}
	if err := ValidateStagnation(Stagnation{Enabled: true, WindowSeconds: 0}); !errors.Is(err, ErrValidation) {
		t.Fatalf("enabled stagnation with window=0 must fail: %v", err)
	}
	if err := ValidateStagnation(Stagnation{Enabled: false, WindowSeconds: -10}); !errors.Is(err, ErrValidation) {
		t.Fatalf("negative stagnation window must fail: %v", err)
	}
	ms := MergeStagnation(Stagnation{Enabled: false, WindowSeconds: 600}, &StagnationPatch{Enabled: boolPtr(true)})
	if !ms.Enabled || ms.WindowSeconds != 600 {
		t.Fatalf("unexpected merged stagnation: %+v", ms)
	}
	if err := ValidateStagnation(ms); err != nil {
		t.Fatalf("merged stagnation should be valid: %v", err)
	}
}

func TestValidateAndNormalizePolicy(t *testing.T) {
	t.Parallel()

	// Empty policy normalizes arrays to [] and window timezone to UTC, keeping AllowedMethods nil.
	empty := &Policy{}
	if err := ValidateAndNormalizePolicy(empty); err != nil {
		t.Fatalf("empty policy should be valid: %v", err)
	}
	if empty.Exclusions == nil || empty.RateLimits == nil || empty.TestAccounts == nil || empty.KnownIssues == nil {
		t.Fatalf("nil slices must be normalized to empty slices")
	}
	if empty.Window.Timezone != "UTC" {
		t.Fatalf("default timezone=%q, want UTC", empty.Window.Timezone)
	}
	if empty.AllowedMethods != nil {
		t.Fatalf("default allowed_methods=%v, want nil", *empty.AllowedMethods)
	}

	// Full valid policy.
	methods := []string{"GET", "HEAD", "POST"}
	full := &Policy{
		Name: "Strict Policy",
		Exclusions: []PolicyExclusion{
			{Type: "root_domain", Value: "payments.example.com", Reason: "out of scope"},
			{Type: "subdomain", Value: "auth.staging.example.com"},
			{Type: "wildcard", Value: "*.cdn.example.com"},
			{Type: "url", Value: "https://example.com/logout"},
			{Type: "ip", Value: "198.51.100.10"},
			{Type: "cidr", Value: "203.0.113.0/24"},
			{Type: "other", Value: "Do not perform social engineering"},
		},
		RateLimits: []RateLimitRule{
			{Target: "global", RequestsPerSecond: floatPtr(5)},
			{Target: "host", TargetValue: "api.example.com", RequestsPerSecond: floatPtr(0), RequestsPerMinute: floatPtr(60), MaxConcurrent: intPtr(4)},
			{Target: "path_prefix", TargetValue: "/api/v1/", MaxConcurrent: intPtr(2)},
		},
		Window: PolicyWindow{
			Timezone:   "America/Sao_Paulo",
			StartAt:    "2026-01-01T00:00:00Z",
			EndAt:      "2026-12-31T23:59:59Z",
			DaysOfWeek: []string{"mon", "tue", "wed", "thu", "fri"},
			DailyStart: "09:00",
			DailyEnd:   "18:00",
		},
		AllowedMethods: &methods,
		TestAccounts: []TestAccount{
			{Label: "standard-user", Identifier: "qa-user-01@example.com", Role: "member", Notes: "seeded account"},
		},
		SeverityRubric: SeverityRubric{
			Critical: "RCE or full auth bypass",
			High:     "Cross-tenant data access",
			Medium:   "Stored XSS",
			Low:      "Info leak",
			Notes:    "CVSS v3.1 reference",
		},
		KnownIssues: []KnownIssue{
			{Title: "Self-XSS on profile", Disposition: "out_of_scope", Reference: "https://tracker.example/1"},
			{Title: "Legacy TLS on dev", Disposition: "accepted_risk"},
		},
		SubmissionTemplate: SubmissionTemplate{
			TitleExample: "[High] IDOR on /api/v1/orders",
			BodyMarkdown: "## Summary\nDescribe impact and PoC.",
			Fields: []SubmissionTemplateField{
				{Name: "impact_summary", Label: "Impact", Required: true},
				{Name: "repro_steps_1", Required: false},
			},
		},
	}
	if err := ValidateAndNormalizePolicy(full); err != nil {
		t.Fatalf("full valid policy rejected: %v", err)
	}

	// Empty allowed_methods slice [] is valid (distinct from nil).
	emptyMethods := []string{}
	pEmptyMethods := &Policy{AllowedMethods: &emptyMethods}
	if err := ValidateAndNormalizePolicy(pEmptyMethods); err != nil {
		t.Fatalf("empty allowed_methods slice must be valid: %v", err)
	}
	if pEmptyMethods.AllowedMethods == nil || len(*pEmptyMethods.AllowedMethods) != 0 {
		t.Fatalf("empty allowed_methods slice not preserved")
	}

	// Invalid policy cases.
	badMethodsLower := []string{"get"}
	badMethodsDup := []string{"GET", "GET"}
	badMethodsTrace := []string{"TRACE"}
	tooManyExclusions := make([]PolicyExclusion, MaxCampaignListItems+1)
	for i := range tooManyExclusions {
		tooManyExclusions[i] = PolicyExclusion{Type: "other", Value: fmt.Sprintf("item-%d", i)}
	}

	invalidPolicies := []struct {
		name string
		pol  Policy
	}{
		{"bad exclusion type", Policy{Exclusions: []PolicyExclusion{{Type: "asn", Value: "AS123"}}}},
		{"empty exclusion value", Policy{Exclusions: []PolicyExclusion{{Type: "other", Value: "   "}}}},
		{"bad domain exclusion", Policy{Exclusions: []PolicyExclusion{{Type: "root_domain", Value: "https://example.com"}}}},
		{"ip as domain exclusion", Policy{Exclusions: []PolicyExclusion{{Type: "root_domain", Value: "1.2.3.4"}}}},
		{"bad wildcard", Policy{Exclusions: []PolicyExclusion{{Type: "wildcard", Value: "example.com"}}}},
		{"double wildcard", Policy{Exclusions: []PolicyExclusion{{Type: "wildcard", Value: "*.*.example.com"}}}},
		{"bad url scheme", Policy{Exclusions: []PolicyExclusion{{Type: "url", Value: "ftp://example.com/a"}}}},
		{"url without host", Policy{Exclusions: []PolicyExclusion{{Type: "url", Value: "https:///path"}}}},
		{"bad ip", Policy{Exclusions: []PolicyExclusion{{Type: "ip", Value: "999.1.1.1"}}}},
		{"bad cidr", Policy{Exclusions: []PolicyExclusion{{Type: "cidr", Value: "192.0.2.1/99"}}}},
		{"too many exclusions", Policy{Exclusions: tooManyExclusions}},
		{"bad rate_limit target", Policy{RateLimits: []RateLimitRule{{Target: "ip", TargetValue: "1.2.3.4", RequestsPerSecond: floatPtr(1)}}}},
		{"global with target_value", Policy{RateLimits: []RateLimitRule{{Target: "global", TargetValue: "example.com", RequestsPerSecond: floatPtr(1)}}}},
		{"host missing target_value", Policy{RateLimits: []RateLimitRule{{Target: "host", RequestsPerSecond: floatPtr(1)}}}},
		{"path_prefix without slash", Policy{RateLimits: []RateLimitRule{{Target: "path_prefix", TargetValue: "api/v1", RequestsPerSecond: floatPtr(1)}}}},
		{"rate_limit zero limits", Policy{RateLimits: []RateLimitRule{{Target: "global", RequestsPerSecond: floatPtr(0), RequestsPerMinute: floatPtr(0)}}}},
		{"rate_limit negative", Policy{RateLimits: []RateLimitRule{{Target: "global", RequestsPerSecond: floatPtr(-1), RequestsPerMinute: floatPtr(10)}}}},
		{"rate_limit max_concurrent zero", Policy{RateLimits: []RateLimitRule{{Target: "global", RequestsPerSecond: floatPtr(5), MaxConcurrent: intPtr(0)}}}},
		{"bad timezone", Policy{Window: PolicyWindow{Timezone: "Mars/Olympus"}}},
		{"local timezone rejected", Policy{Window: PolicyWindow{Timezone: "Local"}}},
		{"bad start_at", Policy{Window: PolicyWindow{Timezone: "UTC", StartAt: "2026-01-01"}}},
		{"end before start", Policy{Window: PolicyWindow{Timezone: "UTC", StartAt: "2026-05-01T10:00:00Z", EndAt: "2026-05-01T09:00:00Z"}}},
		{"bad day of week", Policy{Window: PolicyWindow{Timezone: "UTC", DaysOfWeek: []string{"monday"}}}},
		{"dup day of week", Policy{Window: PolicyWindow{Timezone: "UTC", DaysOfWeek: []string{"mon", "mon"}}}},
		{"daily_start without daily_end", Policy{Window: PolicyWindow{Timezone: "UTC", DailyStart: "09:00"}}},
		{"bad daily_start format", Policy{Window: PolicyWindow{Timezone: "UTC", DailyStart: "24:00", DailyEnd: "23:59"}}},
		{"equal daily start/end", Policy{Window: PolicyWindow{Timezone: "UTC", DailyStart: "09:00", DailyEnd: "09:00"}}},
		{"lowercase allowed method", Policy{AllowedMethods: &badMethodsLower}},
		{"duplicate allowed method", Policy{AllowedMethods: &badMethodsDup}},
		{"unsupported allowed method", Policy{AllowedMethods: &badMethodsTrace}},
		{"test account missing label", Policy{TestAccounts: []TestAccount{{Identifier: "u1"}}}},
		{"test account missing identifier", Policy{TestAccounts: []TestAccount{{Label: "u1"}}}},
		{"known issue missing title", Policy{KnownIssues: []KnownIssue{{Disposition: "duplicate"}}}},
		{"known issue bad disposition", Policy{KnownIssues: []KnownIssue{{Title: "x", Disposition: "wontfix"}}}},
		{"submission template missing body", Policy{SubmissionTemplate: SubmissionTemplate{TitleExample: "x"}}},
		{"submission template body > 64KiB", Policy{SubmissionTemplate: SubmissionTemplate{BodyMarkdown: strings.Repeat("a", MaxSubmissionBodyBytes+1)}}},
		{"submission field bad regex", Policy{SubmissionTemplate: SubmissionTemplate{BodyMarkdown: "ok", Fields: []SubmissionTemplateField{{Name: "BadName"}}}}},
		{"submission field duplicate", Policy{SubmissionTemplate: SubmissionTemplate{BodyMarkdown: "ok", Fields: []SubmissionTemplateField{{Name: "poc"}, {Name: "poc"}}}}},
	}
	for _, tc := range invalidPolicies {
		p := tc.pol
		err := ValidateAndNormalizePolicy(&p)
		if err == nil {
			t.Fatalf("%s: expected validation error, got nil", tc.name)
		}
		if !errors.Is(err, ErrValidation) {
			t.Fatalf("%s: expected ErrValidation, got %v", tc.name, err)
		}
	}
}

func TestPolicyJSONRejectsSecretsAndUnknownFields(t *testing.T) {
	t.Parallel()

	secretKeys := []string{"password", "token", "cookie", "secret", "api_key", "credential"}
	for _, key := range secretKeys {
		raw := fmt.Sprintf(`{"label":"qa","identifier":"qa@example.com","%s":"super-secret"}`, key)
		var ta TestAccount
		err := json.Unmarshal([]byte(raw), &ta)
		if !errors.Is(err, ErrValidation) {
			t.Fatalf("test_account with %q: expected ErrValidation, got %v", key, err)
		}
	}

	var w PolicyWindow
	if err := json.Unmarshal([]byte(`{"timezone":"UTC","unknown_key":true}`), &w); !errors.Is(err, ErrValidation) {
		t.Fatalf("window with unknown key: expected ErrValidation, got %v", err)
	}

	var st SubmissionTemplate
	if err := json.Unmarshal([]byte(`{"body_markdown":""}`), &st); !errors.Is(err, ErrValidation) {
		t.Fatalf("submission_template with empty body_markdown: expected ErrValidation, got %v", err)
	}
	if err := json.Unmarshal([]byte(`{}`), &st); err != nil {
		t.Fatalf("empty submission_template {} should decode cleanly: %v", err)
	}
}

// =====================================================================
// Integration tests (PostgreSQL via ARTEX_PG_DSN)
// =====================================================================

func TestProgramPolicyCampaignCRUDAndUsage(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	suffix := time.Now().UnixNano()
	companyA, _, err := d.Companies().UpsertCompany(fmt.Sprintf("CampCo A %d", suffix), "")
	if err != nil {
		t.Fatalf("create companyA: %v", err)
	}
	companyB, _, err := d.Companies().UpsertCompany(fmt.Sprintf("CampCo B %d", suffix), "")
	if err != nil {
		t.Fatalf("create companyB: %v", err)
	}

	// Track IDs for ordered cleanup.
	var createdTaskIDs []int64
	var createdCampaignIDs []int64
	var createdPolicyIDs []int64
	var createdProgramIDs []int64
	t.Cleanup(func() {
		for _, tid := range createdTaskIDs {
			_, _ = d.Exec(`DELETE FROM tool_usage WHERE task_id = $1`, tid)
			_, _ = d.Exec(`DELETE FROM task_campaign_state WHERE task_id = $1`, tid)
			_, _ = d.Exec(`DELETE FROM tasks WHERE id = $1`, tid)
		}
		for _, cid := range createdCampaignIDs {
			_, _ = d.Exec(`DELETE FROM campaigns WHERE id = $1`, cid)
		}
		for _, pid := range createdPolicyIDs {
			_, _ = d.Exec(`DELETE FROM policies WHERE id = $1`, pid)
		}
		for _, prid := range createdProgramIDs {
			_, _ = d.Exec(`DELETE FROM programs WHERE id = $1`, prid)
		}
		_ = d.Companies().DeleteCompany(companyA)
		_ = d.Companies().DeleteCompany(companyB)
	})

	// 1. Program validation & creation.
	if _, err := d.CreateProgram(ProgramCreateInput{CompanyID: 1 << 60, Name: "Missing Co"}); !errors.Is(err, ErrValidation) {
		t.Fatalf("missing company: expected ErrValidation, got %v", err)
	}
	progA, err := d.CreateProgram(ProgramCreateInput{
		CompanyID:   companyA,
		Name:        fmt.Sprintf("Program A %d", suffix),
		Description: "Primary bug bounty program",
	})
	if err != nil {
		t.Fatalf("CreateProgram A: %v", err)
	}
	createdProgramIDs = append(createdProgramIDs, progA.ID)
	if progA.Status != ProgramStatusActive || progA.CompanyID != companyA {
		t.Fatalf("unexpected progA: %+v", progA)
	}

	progB, err := d.CreateProgram(ProgramCreateInput{
		CompanyID: companyB,
		Name:      fmt.Sprintf("Program B %d", suffix),
	})
	if err != nil {
		t.Fatalf("CreateProgram B: %v", err)
	}
	createdProgramIDs = append(createdProgramIDs, progB.ID)

	// Company deletion must be blocked with ErrCompanyHasPrograms (wrapping ErrConflict).
	err = d.Companies().DeleteCompany(companyA)
	if !errors.Is(err, ErrCompanyHasPrograms) || !errors.Is(err, ErrConflict) {
		t.Fatalf("DeleteCompany with program: expected ErrCompanyHasPrograms/ErrConflict, got %v", err)
	}

	// Program Get + List with company filter.
	gotProgA, err := d.GetProgram(progA.ID)
	if err != nil || gotProgA.Name != progA.Name {
		t.Fatalf("GetProgram: %+v, err=%v", gotProgA, err)
	}
	listedProgs, totalProgs, err := d.ListPrograms(ProgramListFilter{CompanyID: &companyA, Status: ProgramStatusActive})
	if err != nil || totalProgs != 1 || len(listedProgs) != 1 || listedProgs[0].ID != progA.ID {
		t.Fatalf("ListPrograms filtered: total=%d len=%d err=%v", totalProgs, len(listedProgs), err)
	}

	// Program archive read-only rule.
	if _, err := d.UpdateProgram(progA.ID, ProgramPatch{Status: strPtr(ProgramStatusArchived)}); err != nil {
		t.Fatalf("archive progA: %v", err)
	}
	if _, err := d.UpdateProgram(progA.ID, ProgramPatch{Name: strPtr("Mutated")}); !errors.Is(err, ErrConflict) {
		t.Fatalf("edit archived program name: expected ErrConflict, got %v", err)
	}
	// Policy creation under archived program fails 409.
	if _, err := d.CreatePolicy(progA.ID, PolicyInput{Name: "Blocked"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("CreatePolicy under archived program: expected ErrConflict, got %v", err)
	}
	// Reactivate program A.
	if _, err := d.UpdateProgram(progA.ID, ProgramPatch{Status: strPtr(ProgramStatusActive)}); err != nil {
		t.Fatalf("reactivate progA: %v", err)
	}

	// 2. Policy CRUD & round-trip.
	if _, err := d.CreatePolicy(1<<60, PolicyInput{Name: "NoProg"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("CreatePolicy missing program: expected ErrNotFound, got %v", err)
	}
	methods := []string{"GET", "POST"}
	polA1, err := d.CreatePolicy(progA.ID, PolicyInput{
		Name: "Policy A1",
		Exclusions: []PolicyExclusion{
			{Type: "wildcard", Value: "*.out.example.com", Reason: "third party"},
			{Type: "cidr", Value: "198.51.100.0/24"},
		},
		RateLimits: []RateLimitRule{
			{Target: "global", RequestsPerSecond: floatPtr(10)},
		},
		Window: &PolicyWindow{
			Timezone:   "America/Sao_Paulo",
			DaysOfWeek: []string{"mon", "wed", "fri"},
			DailyStart: "08:00",
			DailyEnd:   "20:00",
		},
		AllowedMethods: &methods,
		TestAccounts: []TestAccount{
			{Label: "alice", Identifier: "alice@example.com", Role: "user"},
		},
		SeverityRubric: SeverityRubric{Critical: "RCE"},
		KnownIssues:    []KnownIssue{{Title: "Known CORS", Disposition: "accepted_risk"}},
		SubmissionTemplate: SubmissionTemplate{
			TitleExample: "[High] Issue",
			BodyMarkdown: "## Steps\n1. Run PoC",
			Fields:       []SubmissionTemplateField{{Name: "steps", Required: true}},
		},
	})
	if err != nil {
		t.Fatalf("CreatePolicy A1: %v", err)
	}
	createdPolicyIDs = append(createdPolicyIDs, polA1.ID)

	polA2, err := d.CreatePolicy(progA.ID, PolicyInput{Name: "Policy A2"})
	if err != nil {
		t.Fatalf("CreatePolicy A2: %v", err)
	}
	createdPolicyIDs = append(createdPolicyIDs, polA2.ID)

	polB1, err := d.CreatePolicy(progB.ID, PolicyInput{Name: "Policy B1"})
	if err != nil {
		t.Fatalf("CreatePolicy B1: %v", err)
	}
	createdPolicyIDs = append(createdPolicyIDs, polB1.ID)

	gotPol, err := d.GetPolicy(polA1.ID)
	if err != nil {
		t.Fatalf("GetPolicy A1: %v", err)
	}
	if gotPol.Window.Timezone != "America/Sao_Paulo" || gotPol.AllowedMethods == nil || len(*gotPol.AllowedMethods) != 2 || len(gotPol.Exclusions) != 2 || len(gotPol.TestAccounts) != 1 {
		t.Fatalf("policy round-trip mismatch: %+v", gotPol)
	}

	// UpdatePolicy can clear AllowedMethods to nil and preserve other fields.
	updPol, err := d.UpdatePolicy(polA1.ID, PolicyPatch{
		Name:              strPtr("Policy A1 Updated"),
		AllowedMethodsSet: true,
		AllowedMethods:    nil,
	})
	if err != nil {
		t.Fatalf("UpdatePolicy A1: %v", err)
	}
	if updPol.Name != "Policy A1 Updated" || updPol.AllowedMethods != nil || len(updPol.Exclusions) != 2 {
		t.Fatalf("UpdatePolicy unexpected result: %+v", updPol)
	}

	// Program delete blocked while policies exist.
	if err := d.DeleteProgram(progA.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("DeleteProgram with policies: expected ErrConflict, got %v", err)
	}

	// 3. Campaign CRUD, campaign_budget_state creation, budget reduction checks, usage.
	// Policy from another program must fail validation.
	if _, err := d.CreateCampaign(CampaignCreateInput{
		ProgramID: progA.ID,
		PolicyID:  polB1.ID,
		Name:      "Cross Program",
		Budget:    Budget{TimeSeconds: 3600},
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("cross-program policy: expected ErrValidation, got %v", err)
	}

	campA, err := d.CreateCampaign(CampaignCreateInput{
		ProgramID:   progA.ID,
		PolicyID:    polA1.ID,
		Name:        fmt.Sprintf("Campaign A %d", suffix),
		Description: "Q1 continuous hunt",
		Budget: Budget{
			TimeSeconds: 7200,
			MaxTokens:   1000000,
			MaxCostUSD:  50.0,
			Pricing: BudgetPricing{
				InputUSDPerMillion:  3.0,
				OutputUSDPerMillion: 15.0,
			},
		},
		DefaultTaskBudget: &TaskBudget{TimeSeconds: 1800, MaxTokens: 250000},
		DefaultStagnation: &Stagnation{Enabled: true, WindowSeconds: 900},
	})
	if err != nil {
		t.Fatalf("CreateCampaign A: %v", err)
	}
	createdCampaignIDs = append(createdCampaignIDs, campA.ID)

	// Verify campaign_budget_state row was created in the same transaction.
	var stateCount int
	if err := d.QueryRow(`SELECT count(*) FROM campaign_budget_state WHERE campaign_id = $1`, campA.ID).Scan(&stateCount); err != nil || stateCount != 1 {
		t.Fatalf("expected 1 campaign_budget_state row, got %d (err=%v)", stateCount, err)
	}

	// Policy delete blocked while referenced by campaign.
	if err := d.DeletePolicy(polA1.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("DeletePolicy referenced by campaign: expected ErrConflict, got %v", err)
	}

	// UpdateCampaign: switch policy within same program succeeds, cross-program fails.
	if _, err := d.UpdateCampaign(campA.ID, CampaignPatch{PolicyID: int64Ptr(polB1.ID)}); !errors.Is(err, ErrValidation) {
		t.Fatalf("UpdateCampaign cross-program policy: expected ErrValidation, got %v", err)
	}
	campA, err = d.UpdateCampaign(campA.ID, CampaignPatch{PolicyID: int64Ptr(polA2.ID)})
	if err != nil || campA.PolicyID != polA2.ID {
		t.Fatalf("UpdateCampaign same-program policy: %+v, err=%v", campA, err)
	}

	// Archived program blocks policy update/delete and campaign content edit.
	if _, err := d.UpdateProgram(progA.ID, ProgramPatch{Status: strPtr(ProgramStatusArchived)}); err != nil {
		t.Fatalf("archive progA: %v", err)
	}
	if _, err := d.UpdatePolicy(polA1.ID, PolicyPatch{Name: strPtr("Nope")}); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdatePolicy under archived program: expected ErrConflict, got %v", err)
	}
	if err := d.DeletePolicy(polA1.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("DeletePolicy under archived program: expected ErrConflict, got %v", err)
	}
	if _, err := d.UpdateCampaign(campA.ID, CampaignPatch{Name: strPtr("Nope")}); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdateCampaign under archived program: expected ErrConflict, got %v", err)
	}
	if _, err := d.UpdateProgram(progA.ID, ProgramPatch{Status: strPtr(ProgramStatusActive)}); err != nil {
		t.Fatalf("reactivate progA: %v", err)
	}

	// Archived campaign is read-only except status.
	if _, err := d.UpdateCampaign(campA.ID, CampaignPatch{Status: strPtr(CampaignStatusArchived)}); err != nil {
		t.Fatalf("archive campA: %v", err)
	}
	if _, err := d.UpdateCampaign(campA.ID, CampaignPatch{Name: strPtr("Blocked")}); !errors.Is(err, ErrConflict) {
		t.Fatalf("edit archived campaign: expected ErrConflict, got %v", err)
	}
	if _, err := d.UpdateCampaign(campA.ID, CampaignPatch{Status: strPtr(CampaignStatusActive)}); err != nil {
		t.Fatalf("reactivate campA: %v", err)
	}

	// Simulate campaign budget consumption + reservation and verify reduction guard.
	startedAt := time.Now().UTC().Add(-120 * time.Second)
	if _, err := d.Exec(`
UPDATE campaign_budget_state
SET clock_started_at = $2,
    tokens_consumed = 300000,
    tokens_reserved = 100000,
    cost_consumed = 12.50,
    cost_reserved = 2.50
WHERE campaign_id = $1`, campA.ID, startedAt); err != nil {
		t.Fatalf("seed campaign_budget_state: %v", err)
	}

	// Reducing max_tokens below 400000 fails 409.
	if _, err := d.UpdateCampaign(campA.ID, CampaignPatch{Budget: &Budget{
		TimeSeconds: 7200, MaxTokens: 399999, MaxCostUSD: 50,
		Pricing: BudgetPricing{InputUSDPerMillion: 3.0},
	}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("reduce max_tokens below consumed+reserved: expected ErrConflict, got %v", err)
	}
	// Reducing max_cost_usd below 15.00 fails 409.
	if _, err := d.UpdateCampaign(campA.ID, CampaignPatch{Budget: &Budget{
		TimeSeconds: 7200, MaxTokens: 1000000, MaxCostUSD: 14.99,
		Pricing: BudgetPricing{InputUSDPerMillion: 3.0},
	}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("reduce max_cost_usd below consumed+reserved: expected ErrConflict, got %v", err)
	}
	// Reducing time_seconds below elapsed (~120s) fails 409.
	if _, err := d.UpdateCampaign(campA.ID, CampaignPatch{Budget: &Budget{
		TimeSeconds: 60, MaxTokens: 1000000, MaxCostUSD: 50,
		Pricing: BudgetPricing{InputUSDPerMillion: 3.0},
	}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("reduce time_seconds below elapsed: expected ErrConflict, got %v", err)
	}
	// Exact boundary / top-up succeeds.
	campA, err = d.UpdateCampaign(campA.ID, CampaignPatch{Budget: &Budget{
		TimeSeconds: 7200, MaxTokens: 400000, MaxCostUSD: 15.0,
		Pricing: BudgetPricing{InputUSDPerMillion: 3.0, OutputUSDPerMillion: 15.0},
	}})
	if err != nil {
		t.Fatalf("exact boundary budget update should succeed: %v", err)
	}

	// Link a live bounty task + task_campaign_state + tool_usage and verify usage + delete block.
	var expID, taskID int64
	if err := d.QueryRow(`INSERT INTO explorations(description, goal) VALUES ('usage-test', 'hunt') RETURNING id`).Scan(&expID); err != nil {
		t.Fatalf("insert exploration: %v", err)
	}
	taskFirstRun := time.Now().UTC().Add(-90 * time.Second)
	taskStoppedAt := taskFirstRun.Add(45 * time.Second)
	if err := d.QueryRow(`
INSERT INTO tasks(name, description, goal, exploration_id, status, engagement_mode, campaign_id, first_run_at)
VALUES ('Bounty Task 1', 'desc', 'goal', $1, 'done', 'bounty', $2, $3)
RETURNING id`, expID, campA.ID, taskFirstRun).Scan(&taskID); err != nil {
		t.Fatalf("insert task: %v", err)
	}
	createdTaskIDs = append(createdTaskIDs, taskID)

	if _, err := d.Exec(`
INSERT INTO task_campaign_state(
    task_id, program_id, campaign_id, policy_id,
    policy_snapshot, effective_budget, effective_stagnation,
    tokens_consumed, tokens_reserved, cost_consumed, cost_reserved,
    last_progress_at, stop_reason, stopped_at
) VALUES (
    $1, $2, $3, $4,
    '{}'::jsonb, '{"time_seconds":1800,"max_tokens":250000,"max_cost_usd":20}'::jsonb,
    '{"enabled":true,"window_seconds":900}'::jsonb,
    150000, 10000, 7.5, 0.5,
    $5, 'stagnated', $6
)`, taskID, progA.ID, campA.ID, polA2.ID, taskFirstRun.Add(20*time.Second), taskStoppedAt); err != nil {
		t.Fatalf("insert task_campaign_state: %v", err)
	}

	// Record 2 egress-capable tool calls (Bash, WebFetch) and 1 non-egress tool call (Read).
	for _, tk := range []string{"Bash", "WebFetch", "read_file"} {
		if _, err := d.Exec(`INSERT INTO tool_usage(tool_key, agent_key, task_id, exploration_id) VALUES ($1, 'worker', $2, $3)`, tk, taskID, expID); err != nil {
			t.Fatalf("insert tool_usage: %v", err)
		}
	}

	usage, err := d.GetCampaignUsage(campA.ID)
	if err != nil {
		t.Fatalf("GetCampaignUsage: %v", err)
	}
	if usage.TokensConsumed != 300000 || usage.TokensReserved != 100000 {
		t.Fatalf("unexpected aggregate tokens: %+v", usage)
	}
	if usage.TokensRemaining == nil || *usage.TokensRemaining != 0 {
		t.Fatalf("expected tokens_remaining=0, got %v", usage.TokensRemaining)
	}
	if usage.CostRemaining == nil || math.Abs(*usage.CostRemaining) > 1e-6 {
		t.Fatalf("expected cost_remaining=0, got %v", usage.CostRemaining)
	}
	if usage.ClockStartedAt == nil || usage.TimeElapsedSeconds < 110 {
		t.Fatalf("unexpected campaign clock/elapsed: %+v", usage)
	}
	if usage.ObservedRequestsApprox != 2 || usage.ObservedRequestsNote == "" {
		t.Fatalf("expected observed_requests_approx=2 with note, got %d (%q)", usage.ObservedRequestsApprox, usage.ObservedRequestsNote)
	}
	if len(usage.Tasks) != 1 {
		t.Fatalf("expected 1 task in usage, got %d", len(usage.Tasks))
	}
	tu := usage.Tasks[0]
	if tu.TaskID != taskID || tu.StopReason != "stagnated" || tu.StoppedAt == nil || tu.TimeElapsedSeconds != 45 || tu.ObservedRequestsApprox != 2 {
		t.Fatalf("unexpected per-task usage: %+v", tu)
	}
	if tu.TokensRemaining == nil || *tu.TokensRemaining != 90000 {
		t.Fatalf("expected task tokens_remaining=90000, got %v", tu.TokensRemaining)
	}

	// DeleteCampaign blocked while live task exists.
	if err := d.DeleteCampaign(campA.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("DeleteCampaign with live task: expected ErrConflict, got %v", err)
	}

	// Soft-deleting the task allows DeleteCampaign to succeed.
	if _, err := d.Exec(`UPDATE tasks SET deleted_at = now() WHERE id = $1`, taskID); err != nil {
		t.Fatalf("soft-delete task: %v", err)
	}
	if err := d.DeleteCampaign(campA.ID); err != nil {
		t.Fatalf("DeleteCampaign after task soft-delete: %v", err)
	}

	// Clean up policies and programs via domain methods to verify delete path & company delete unblock.
	if err := d.DeletePolicy(polA1.ID); err != nil {
		t.Fatalf("DeletePolicy A1: %v", err)
	}
	if err := d.DeletePolicy(polA2.ID); err != nil {
		t.Fatalf("DeletePolicy A2: %v", err)
	}
	if err := d.DeleteProgram(progA.ID); err != nil {
		t.Fatalf("DeleteProgram A: %v", err)
	}
	if err := d.Companies().DeleteCompany(companyA); err != nil {
		t.Fatalf("DeleteCompany A after program deleted: %v", err)
	}
}
