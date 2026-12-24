package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"testing"
	"time"
)

// =====================================================================
// Pure unit tests (run without PostgreSQL)
// =====================================================================

func TestNormalizeEngagementMode(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", EngagementModePentest, false},
		{"   ", EngagementModePentest, false},
		{"pentest", EngagementModePentest, false},
		{" bounty ", EngagementModeBounty, false},
		{"redteam", EngagementModeRedteam, false},
		{"BOUNTY", "", true},
		{"ctf", "", true},
	}
	for _, tc := range cases {
		got, err := NormalizeEngagementMode(tc.in)
		if tc.wantErr {
			if !errors.Is(err, ErrValidation) {
				t.Fatalf("NormalizeEngagementMode(%q): expected ErrValidation, got %v", tc.in, err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("NormalizeEngagementMode(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
}

func TestRemainingAndElapsedHelpers(t *testing.T) {
	t.Parallel()

	// RemainingInt64: limit<=0 -> nil (unlimited); positive -> max(0, limit-used).
	if got := RemainingInt64(0, 50); got != nil {
		t.Fatalf("RemainingInt64(0, 50) = %d, want nil", *got)
	}
	if got := RemainingInt64(-10, 5); got != nil {
		t.Fatalf("RemainingInt64(-10, 5) = %d, want nil", *got)
	}
	if got := RemainingInt64(100, 35); got == nil || *got != 65 {
		t.Fatalf("RemainingInt64(100, 35) = %v, want 65", got)
	}
	if got := RemainingInt64(100, 140); got == nil || *got != 0 {
		t.Fatalf("RemainingInt64(100, 140) = %v, want 0", got)
	}

	// RemainingFloat64: limit<=0 -> nil (unlimited); positive -> max(0, limit-used).
	if got := RemainingFloat64(0, 2.5); got != nil {
		t.Fatalf("RemainingFloat64(0, 2.5) = %v, want nil", *got)
	}
	if got := RemainingFloat64(10.0, 3.25); got == nil || math.Abs(*got-6.75) > 1e-9 {
		t.Fatalf("RemainingFloat64(10.0, 3.25) = %v, want 6.75", got)
	}
	if got := RemainingFloat64(10.0, 12.5); got == nil || *got != 0 {
		t.Fatalf("RemainingFloat64(10.0, 12.5) = %v, want 0", got)
	}

	// ElapsedSeconds: nil start -> 0; running -> now-start; stopped -> min(now,stopped)-start.
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	start := now.Add(-120 * time.Second)
	stopped := start.Add(45 * time.Second)
	futureStopped := now.Add(30 * time.Second)
	completed := start.Add(70 * time.Second)
	futureStart := now.Add(10 * time.Second)

	if got := ElapsedSeconds(nil, nil, nil, now); got != 0 {
		t.Fatalf("ElapsedSeconds(nil) = %d, want 0", got)
	}
	if got := ElapsedSeconds(&start, nil, nil, now); got != 120 {
		t.Fatalf("ElapsedSeconds(running) = %d, want 120", got)
	}
	if got := ElapsedSeconds(&start, &stopped, &completed, now); got != 45 {
		t.Fatalf("ElapsedSeconds(stopped) = %d, want 45", got)
	}
	if got := ElapsedSeconds(&start, &futureStopped, nil, now); got != 120 {
		t.Fatalf("ElapsedSeconds(stopped in future) = %d, want 120 (clamped to now)", got)
	}
	if got := ElapsedSeconds(&start, nil, &completed, now); got != 70 {
		t.Fatalf("ElapsedSeconds(completed) = %d, want 70", got)
	}
	if got := ElapsedSeconds(&futureStart, nil, nil, now); got != 0 {
		t.Fatalf("ElapsedSeconds(futureStart) = %d, want 0", got)
	}
}

func TestResolveTaskCampaignSetup(t *testing.T) {
	t.Parallel()

	prog := &Program{ID: 10, CompanyID: 1, Name: "Prog A", Status: ProgramStatusActive}
	pol := &Policy{ID: 20, ProgramID: 10, Name: "Pol A"}
	camp := &Campaign{
		ID:                30,
		ProgramID:         10,
		PolicyID:          20,
		Name:              "Camp A",
		Status:            CampaignStatusActive,
		Budget:            Budget{TimeSeconds: 7200, MaxTokens: 500000, MaxCostUSD: 25, Pricing: BudgetPricing{InputUSDPerMillion: 3}},
		DefaultTaskBudget: TaskBudget{TimeSeconds: 1800, MaxTokens: 100000, MaxCostUSD: 5},
		DefaultStagnation: Stagnation{Enabled: true, WindowSeconds: 600},
	}

	// Merge partial overrides including explicit 0 (removes task cap on that dimension).
	effB, effS, err := ResolveTaskCampaignSetup(camp, prog, pol,
		&TaskBudgetCaps{TimeSeconds: int64Ptr(0), MaxTokens: int64Ptr(50000)},
		&StagnationPatch{WindowSeconds: int64Ptr(900)},
	)
	if err != nil {
		t.Fatalf("ResolveTaskCampaignSetup valid: %v", err)
	}
	if effB.TimeSeconds != 0 || effB.MaxTokens != 50000 || effB.MaxCostUSD != 5 {
		t.Fatalf("unexpected effective budget: %+v", effB)
	}
	if !effS.Enabled || effS.WindowSeconds != 900 {
		t.Fatalf("unexpected effective stagnation: %+v", effS)
	}

	// Archived campaign -> ErrConflict.
	archCamp := *camp
	archCamp.Status = CampaignStatusArchived
	if _, _, err := ResolveTaskCampaignSetup(&archCamp, prog, pol, nil, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("archived campaign: want ErrConflict, got %v", err)
	}

	// Archived program -> ErrConflict.
	archProg := *prog
	archProg.Status = ProgramStatusArchived
	if _, _, err := ResolveTaskCampaignSetup(camp, &archProg, pol, nil, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("archived program: want ErrConflict, got %v", err)
	}

	// Campaign of another program -> ErrValidation.
	otherProg := *prog
	otherProg.ID = 99
	if _, _, err := ResolveTaskCampaignSetup(camp, &otherProg, pol, nil, nil); !errors.Is(err, ErrValidation) {
		t.Fatalf("campaign of another program: want ErrValidation, got %v", err)
	}

	// Policy of another program -> ErrValidation.
	otherPol := *pol
	otherPol.ProgramID = 99
	if _, _, err := ResolveTaskCampaignSetup(camp, prog, &otherPol, nil, nil); !errors.Is(err, ErrValidation) {
		t.Fatalf("policy of another program: want ErrValidation, got %v", err)
	}

	// Invalid stagnation after merge (enabled=true + window_seconds=0) -> ErrValidation.
	if _, _, err := ResolveTaskCampaignSetup(camp, prog, pol, nil, &StagnationPatch{WindowSeconds: int64Ptr(0)}); !errors.Is(err, ErrValidation) {
		t.Fatalf("enabled stagnation merged to window=0: want ErrValidation, got %v", err)
	}

	// Invalid negative task budget override -> ErrValidation.
	if _, _, err := ResolveTaskCampaignSetup(camp, prog, pol, &TaskBudgetCaps{MaxTokens: int64Ptr(-1)}, nil); !errors.Is(err, ErrValidation) {
		t.Fatalf("negative task budget: want ErrValidation, got %v", err)
	}
}

func TestTaskCampaignStateViewJSONContract(t *testing.T) {
	t.Parallel()

	// Non-bounty view must serialize applicable=false and history=[].
	view := TaskCampaignStateView{
		Applicable:     false,
		TaskID:         7,
		EngagementMode: EngagementModePentest,
		History:        []TaskCampaignStop{},
	}
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if v, ok := m["applicable"].(bool); !ok || v {
		t.Fatalf("applicable=%v (ok=%v), want false", v, ok)
	}
	if hist, ok := m["history"].([]any); !ok || len(hist) != 0 {
		t.Fatalf("history=%v (ok=%v), want empty array", m["history"], ok)
	}
	if _, hasUsage := m["usage"]; hasUsage {
		t.Fatalf("pentest view must omit usage: %s", raw)
	}
}

// =====================================================================
// PostgreSQL integration tests (skip when ARTEX_PG_DSN unavailable)
// =====================================================================

func TestTaskCampaignCreatePreStartEditAndStateView(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	suffix := time.Now().UnixNano()

	coA, _, err := d.Companies().UpsertCompany(fmt.Sprintf("T5 Co A %d", suffix), "")
	if err != nil {
		t.Fatalf("UpsertCompany A: %v", err)
	}
	coB, _, err := d.Companies().UpsertCompany(fmt.Sprintf("T5 Co B %d", suffix), "")
	if err != nil {
		t.Fatalf("UpsertCompany B: %v", err)
	}

	var taskIDs []int64
	var campIDs []int64
	var polIDs []int64
	var progIDs []int64
	t.Cleanup(func() {
		for _, tid := range taskIDs {
			_, _ = d.Exec(`DELETE FROM tool_usage WHERE task_id = $1`, tid)
			_ = d.DeleteTask(tid)
		}
		for _, cid := range campIDs {
			_, _ = d.Exec(`DELETE FROM campaigns WHERE id = $1`, cid)
		}
		for _, pid := range polIDs {
			_, _ = d.Exec(`DELETE FROM policies WHERE id = $1`, pid)
		}
		for _, prid := range progIDs {
			_, _ = d.Exec(`DELETE FROM programs WHERE id = $1`, prid)
		}
		_ = d.Companies().DeleteCompany(coA)
		_ = d.Companies().DeleteCompany(coB)
	})

	progA, err := d.CreateProgram(ProgramCreateInput{CompanyID: coA, Name: fmt.Sprintf("T5 Prog A %d", suffix)})
	if err != nil {
		t.Fatalf("CreateProgram A: %v", err)
	}
	progIDs = append(progIDs, progA.ID)

	progB, err := d.CreateProgram(ProgramCreateInput{CompanyID: coB, Name: fmt.Sprintf("T5 Prog B %d", suffix)})
	if err != nil {
		t.Fatalf("CreateProgram B: %v", err)
	}
	progIDs = append(progIDs, progB.ID)

	methods := []string{"GET", "POST"}
	polA, err := d.CreatePolicy(progA.ID, PolicyInput{
		Name:           "Pol A v1",
		Exclusions:     []PolicyExclusion{{Type: "root_domain", Value: "excluded.example.com", Reason: "oos"}},
		AllowedMethods: &methods,
		TestAccounts:   []TestAccount{{Label: "qa", Identifier: "qa@example.com"}},
	})
	if err != nil {
		t.Fatalf("CreatePolicy A: %v", err)
	}
	polIDs = append(polIDs, polA.ID)

	polB, err := d.CreatePolicy(progB.ID, PolicyInput{Name: "Pol B v1"})
	if err != nil {
		t.Fatalf("CreatePolicy B: %v", err)
	}
	polIDs = append(polIDs, polB.ID)

	campA, err := d.CreateCampaign(CampaignCreateInput{
		ProgramID: progA.ID,
		PolicyID:  polA.ID,
		Name:      fmt.Sprintf("T5 Camp A %d", suffix),
		Budget: Budget{
			TimeSeconds: 7200,
			MaxTokens:   500000,
			MaxCostUSD:  20.0,
			Pricing:     BudgetPricing{InputUSDPerMillion: 3.0, OutputUSDPerMillion: 15.0},
		},
		DefaultTaskBudget: &TaskBudget{TimeSeconds: 1800, MaxTokens: 100000, MaxCostUSD: 5.0},
		DefaultStagnation: &Stagnation{Enabled: true, WindowSeconds: 600},
	})
	if err != nil {
		t.Fatalf("CreateCampaign A: %v", err)
	}
	campIDs = append(campIDs, campA.ID)

	campB, err := d.CreateCampaign(CampaignCreateInput{
		ProgramID:         progB.ID,
		PolicyID:          polB.ID,
		Name:              fmt.Sprintf("T5 Camp B %d", suffix),
		Budget:            Budget{TimeSeconds: 3600},
		DefaultTaskBudget: &TaskBudget{TimeSeconds: 900},
		DefaultStagnation: &Stagnation{Enabled: false, WindowSeconds: 0},
	})
	if err != nil {
		t.Fatalf("CreateCampaign B: %v", err)
	}
	campIDs = append(campIDs, campB.ID)

	// --- 1. Bounty creation: transactional state + policy snapshot + merge with explicit 0 ---
	bountyTask, err := d.CreateTaskWithOptions("t5-bounty-main", "find bugs", TaskCreateOptions{
		Name:               "Bounty Main",
		EngagementMode:     EngagementModeBounty,
		CampaignID:         int64Ptr(campA.ID),
		TaskBudgetOverride: &TaskBudgetCaps{TimeSeconds: int64Ptr(0), MaxTokens: int64Ptr(40000)},
		StagnationOverride: &StagnationPatch{WindowSeconds: int64Ptr(900)},
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions bounty: %v", err)
	}
	taskIDs = append(taskIDs, bountyTask.ID)

	st, err := d.GetTaskCampaignState(bountyTask.ID)
	if err != nil {
		t.Fatalf("GetTaskCampaignState: %v", err)
	}
	if st.ProgramID != progA.ID || st.CampaignID != campA.ID || st.PolicyID != polA.ID {
		t.Fatalf("state IDs mismatch: %+v", st)
	}
	if st.PolicySnapshot.Name != "Pol A v1" || len(st.PolicySnapshot.Exclusions) != 1 {
		t.Fatalf("policy snapshot mismatch: %+v", st.PolicySnapshot)
	}
	// Explicit 0 removes time cap; override 40000 replaces default 100000; cost inherits 5.0.
	if st.EffectiveBudget.TimeSeconds != 0 || st.EffectiveBudget.MaxTokens != 40000 || st.EffectiveBudget.MaxCostUSD != 5.0 {
		t.Fatalf("effective budget mismatch: %+v", st.EffectiveBudget)
	}
	if st.BudgetOverride.TimeSeconds == nil || *st.BudgetOverride.TimeSeconds != 0 ||
		st.BudgetOverride.MaxTokens == nil || *st.BudgetOverride.MaxTokens != 40000 ||
		st.BudgetOverride.MaxCostUSD != nil {
		t.Fatalf("budget override mismatch: %+v", st.BudgetOverride)
	}
	if !st.EffectiveStagnation.Enabled || st.EffectiveStagnation.WindowSeconds != 900 {
		t.Fatalf("effective stagnation mismatch: %+v", st.EffectiveStagnation)
	}

	// Mutating policy & default_task_budget after creation must NOT mutate existing task snapshot,
	// whereas updating live campaign budget DOES reflect in GetTaskCampaignStateView.
	if _, err := d.UpdatePolicy(polA.ID, PolicyPatch{Name: strPtr("Pol A v2")}); err != nil {
		t.Fatalf("UpdatePolicy: %v", err)
	}
	if _, err := d.UpdateCampaign(campA.ID, CampaignPatch{
		Budget: &Budget{
			TimeSeconds: 9000,
			MaxTokens:   600000,
			MaxCostUSD:  30.0,
			Pricing:     BudgetPricing{InputUSDPerMillion: 3.0, OutputUSDPerMillion: 15.0},
		},
		DefaultTaskBudget: &TaskBudget{TimeSeconds: 300, MaxTokens: 10000},
	}); err != nil {
		t.Fatalf("UpdateCampaign: %v", err)
	}

	stAfter, err := d.GetTaskCampaignState(bountyTask.ID)
	if err != nil {
		t.Fatalf("GetTaskCampaignState after camp update: %v", err)
	}
	if stAfter.PolicySnapshot.Name != "Pol A v1" || stAfter.EffectiveBudget.MaxTokens != 40000 {
		t.Fatalf("existing task snapshot/effective budget drifted after policy/default update: %+v", stAfter)
	}

	// --- 2. Pentest & Redteam with optional campaign_id (no state created) ---
	pentestWithCamp, err := d.CreateTaskWithOptions("t5-pentest-camp", "pentest", TaskCreateOptions{
		EngagementMode: EngagementModePentest,
		CampaignID:     int64Ptr(campA.ID),
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions pentest with campaign: %v", err)
	}
	taskIDs = append(taskIDs, pentestWithCamp.ID)
	if _, err := d.GetTaskCampaignState(pentestWithCamp.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pentest task must not have task_campaign_state, got err=%v", err)
	}

	redteamWithCamp, err := d.CreateTaskWithOptions("t5-redteam-camp", "redteam", TaskCreateOptions{
		EngagementMode: EngagementModeRedteam,
		CampaignID:     int64Ptr(campA.ID),
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions redteam with campaign: %v", err)
	}
	taskIDs = append(taskIDs, redteamWithCamp.ID)
	if _, err := d.GetTaskCampaignState(redteamWithCamp.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("redteam task must not have task_campaign_state, got err=%v", err)
	}

	// ListTasksByCampaign & ListTaskCampaignStatesByCampaign.
	byCamp, err := d.ListTasksByCampaign(campA.ID)
	if err != nil {
		t.Fatalf("ListTasksByCampaign: %v", err)
	}
	if len(byCamp) != 3 {
		t.Fatalf("ListTasksByCampaign(campA) len=%d, want 3", len(byCamp))
	}
	states, err := d.ListTaskCampaignStatesByCampaign(campA.ID)
	if err != nil {
		t.Fatalf("ListTaskCampaignStatesByCampaign: %v", err)
	}
	if len(states) != 1 || states[0].TaskID != bountyTask.ID {
		t.Fatalf("ListTaskCampaignStatesByCampaign=%+v, want only bountyTask", states)
	}

	// --- 3. Creation rejections & clean rollback ---
	badDesc := fmt.Sprintf("t5-rejected-%d", suffix)
	rejectCases := []struct {
		name    string
		opts    TaskCreateOptions
		wantErr error
	}{
		{"invalid mode", TaskCreateOptions{EngagementMode: "unknown"}, ErrValidation},
		{"bounty without campaign", TaskCreateOptions{EngagementMode: EngagementModeBounty}, ErrValidation},
		{"bounty invalid campaign_id<=0", TaskCreateOptions{EngagementMode: EngagementModeBounty, CampaignID: int64Ptr(0)}, ErrValidation},
		{"bounty missing campaign", TaskCreateOptions{EngagementMode: EngagementModeBounty, CampaignID: int64Ptr(999999999)}, ErrValidation},
		{"pentest with task budget", TaskCreateOptions{EngagementMode: EngagementModePentest, TaskBudgetOverride: &TaskBudgetCaps{TimeSeconds: int64Ptr(60)}}, ErrValidation},
		{"redteam with stagnation", TaskCreateOptions{EngagementMode: EngagementModeRedteam, StagnationOverride: &StagnationPatch{Enabled: boolPtr(true), WindowSeconds: int64Ptr(60)}}, ErrValidation},
		{"bounty negative budget", TaskCreateOptions{EngagementMode: EngagementModeBounty, CampaignID: int64Ptr(campA.ID), TaskBudgetOverride: &TaskBudgetCaps{MaxTokens: int64Ptr(-10)}}, ErrValidation},
		{"bounty stagnation enabled window 0", TaskCreateOptions{EngagementMode: EngagementModeBounty, CampaignID: int64Ptr(campB.ID), StagnationOverride: &StagnationPatch{Enabled: boolPtr(true)}}, ErrValidation},
	}
	for _, tc := range rejectCases {
		if _, err := d.CreateTaskWithOptions(badDesc, "goal", tc.opts); !errors.Is(err, tc.wantErr) {
			t.Fatalf("%s: got err=%v, want %v", tc.name, err, tc.wantErr)
		}
	}

	// Archived campaign & archived program reject new bounty and pentest links (409).
	if _, err := d.UpdateCampaign(campB.ID, CampaignPatch{Status: strPtr(CampaignStatusArchived)}); err != nil {
		t.Fatalf("archive campB: %v", err)
	}
	if _, err := d.CreateTaskWithOptions(badDesc, "goal", TaskCreateOptions{
		EngagementMode: EngagementModeBounty, CampaignID: int64Ptr(campB.ID),
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("bounty with archived campaign: got %v, want ErrConflict", err)
	}
	if _, err := d.CreateTaskWithOptions(badDesc, "goal", TaskCreateOptions{
		EngagementMode: EngagementModePentest, CampaignID: int64Ptr(campB.ID),
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("pentest with archived campaign: got %v, want ErrConflict", err)
	}
	// Reactivate campB, then archive progB -> still ErrConflict!
	if _, err := d.UpdateCampaign(campB.ID, CampaignPatch{Status: strPtr(CampaignStatusActive)}); err != nil {
		t.Fatalf("reactivate campB: %v", err)
	}
	if _, err := d.UpdateProgram(progB.ID, ProgramPatch{Status: strPtr(ProgramStatusArchived)}); err != nil {
		t.Fatalf("archive progB: %v", err)
	}
	if _, err := d.CreateTaskWithOptions(badDesc, "goal", TaskCreateOptions{
		EngagementMode: EngagementModeBounty, CampaignID: int64Ptr(campB.ID),
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("bounty with archived program: got %v, want ErrConflict", err)
	}
	if _, err := d.UpdateProgram(progB.ID, ProgramPatch{Status: strPtr(ProgramStatusActive)}); err != nil {
		t.Fatalf("reactivate progB: %v", err)
	}

	// Confirm zero leaked explorations/tasks from rejected creations.
	var leaked int
	if err := d.QueryRow(`SELECT count(*) FROM explorations WHERE description = $1`, badDesc).Scan(&leaked); err != nil {
		t.Fatalf("check rollback: %v", err)
	}
	if leaked != 0 {
		t.Fatalf("rejected CreateTaskWithOptions leaked %d explorations", leaked)
	}

	// --- 4. GetTaskCampaignStateView: full bounty payload + applicable=false + soft requests ---
	// Seed counters, clock, stop history, and egress/non-egress tool calls.
	now := time.Now().UTC()
	firstRun := now.Add(-100 * time.Second)
	stoppedAt := firstRun.Add(40 * time.Second)
	if _, err := d.Exec(`UPDATE tasks SET first_run_at = $2 WHERE id = $1`, bountyTask.ID, firstRun); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`
UPDATE task_campaign_state
SET tokens_consumed = 12000, tokens_reserved = 3000,
    cost_consumed = 1.25, cost_reserved = 0.25,
    last_progress_at = $2,
    stop_reason = 'stagnated', stopped_at = $3
WHERE task_id = $1`, bountyTask.ID, firstRun.Add(15*time.Second), stoppedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`
UPDATE campaign_budget_state
SET clock_started_at = $2,
    tokens_consumed = 100000, tokens_reserved = 20000,
    cost_consumed = 4.0, cost_reserved = 1.0
WHERE campaign_id = $1`, campA.ID, now.Add(-200*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`
INSERT INTO task_campaign_stops(task_id, stop_reason, stopped_at, detail)
VALUES ($1, 'stagnated', $2, '{"window_seconds":900}'::jsonb)`, bountyTask.ID, stoppedAt); err != nil {
		t.Fatal(err)
	}
	for _, tk := range []string{"Bash", "Bash", "WebFetch", "mcp_browser_nav", "read_file", "report_finding"} {
		if _, err := d.Exec(`INSERT INTO tool_usage(tool_key, agent_key, task_id, exploration_id) VALUES ($1, 'worker', $2, $3)`,
			tk, bountyTask.ID, bountyTask.ExplorationID); err != nil {
			t.Fatal(err)
		}
	}

	view, err := d.GetTaskCampaignStateView(bountyTask.ID)
	if err != nil {
		t.Fatalf("GetTaskCampaignStateView bounty: %v", err)
	}
	if !view.Applicable || view.EngagementMode != EngagementModeBounty {
		t.Fatalf("unexpected bounty view flags: %+v", view)
	}
	if view.ProgramID == nil || *view.ProgramID != progA.ID || view.CampaignID == nil || *view.CampaignID != campA.ID || view.PolicyID == nil || *view.PolicyID != polA.ID {
		t.Fatalf("unexpected view IDs: %+v", view)
	}
	if view.PolicySnapshot == nil || view.PolicySnapshot.Name != "Pol A v1" {
		t.Fatalf("unexpected view policy snapshot: %+v", view.PolicySnapshot)
	}
	if view.Usage == nil {
		t.Fatalf("view.Usage must not be nil")
	}
	// Task elapsed frozen at stoppedAt - firstRun = 40s; time cap=0 -> TimeRemainingSeconds nil.
	if view.Usage.Task.TimeElapsedSeconds != 40 || view.Usage.Task.TimeRemainingSeconds != nil {
		t.Fatalf("unexpected task elapsed/rem: %+v", view.Usage.Task)
	}
	if view.Usage.Task.TokensUsed != 12000 || view.Usage.Task.TokensReserved != 3000 || view.Usage.Task.TokensRemaining == nil || *view.Usage.Task.TokensRemaining != 25000 {
		t.Fatalf("unexpected task tokens: %+v", view.Usage.Task)
	}
	if math.Abs(view.Usage.Task.CostUsed-1.25) > 1e-6 || math.Abs(view.Usage.Task.CostReserved-0.25) > 1e-6 || view.Usage.Task.CostRemaining == nil || math.Abs(*view.Usage.Task.CostRemaining-3.5) > 1e-6 {
		t.Fatalf("unexpected task cost: %+v", view.Usage.Task)
	}
	// 4 egress tool calls (Bash x2, WebFetch, mcp_browser_nav); non-egress ignored.
	if view.Usage.Task.ObservedRequestsApprox != 4 || view.Usage.Task.ObservedRequestsNote == "" {
		t.Fatalf("unexpected observed_requests_approx: %+v", view.Usage.Task)
	}
	// Campaign live budget reflects updated 9000s / 600000 tok / 30 USD!
	if view.Usage.Campaign.Budget.MaxTokens != 600000 || view.Usage.Campaign.TokensRemaining == nil || *view.Usage.Campaign.TokensRemaining != 480000 {
		t.Fatalf("unexpected campaign usage: %+v", view.Usage.Campaign)
	}
	if view.Usage.Campaign.CostRemaining == nil || math.Abs(*view.Usage.Campaign.CostRemaining-25.0) > 1e-6 {
		t.Fatalf("unexpected campaign cost remaining: %+v", view.Usage.Campaign)
	}
	if view.StopReason != StopReasonStagnated || view.StoppedAt == nil || len(view.History) != 1 || view.History[0].StopReason != StopReasonStagnated {
		t.Fatalf("unexpected stop/history: %+v", view)
	}

	// Non-bounty tasks return applicable=false with mode and optional campaign_id.
	pView, err := d.GetTaskCampaignStateView(pentestWithCamp.ID)
	if err != nil {
		t.Fatalf("GetTaskCampaignStateView pentest: %v", err)
	}
	if pView.Applicable || pView.EngagementMode != EngagementModePentest || pView.CampaignID == nil || *pView.CampaignID != campA.ID || pView.Usage != nil || len(pView.History) != 0 {
		t.Fatalf("unexpected pentest view: %+v", pView)
	}
	rView, err := d.GetTaskCampaignStateView(redteamWithCamp.ID)
	if err != nil {
		t.Fatalf("GetTaskCampaignStateView redteam: %v", err)
	}
	if rView.Applicable || rView.EngagementMode != EngagementModeRedteam || rView.CampaignID == nil || *rView.CampaignID != campA.ID {
		t.Fatalf("unexpected redteam view: %+v", rView)
	}

	// --- 5. UpdateTaskEngagementPreStart ---
	// Started bountyTask (first_run_at != nil) -> 409 Conflict!
	if _, err := d.UpdateTaskEngagementPreStart(bountyTask.ID, TaskEngagementPatch{
		EngagementMode: strPtr(EngagementModePentest),
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("edit after first_run_at: got %v, want ErrConflict", err)
	}

	// Create a fresh unstarted pentest task for transition tests.
	preTask, err := d.CreateTaskWithOptions("t5-prestart", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTask preTask: %v", err)
	}
	taskIDs = append(taskIDs, preTask.ID)

	// Empty patch -> ErrValidation.
	if _, err := d.UpdateTaskEngagementPreStart(preTask.ID, TaskEngagementPatch{}); !errors.Is(err, ErrValidation) {
		t.Fatalf("empty patch: got %v, want ErrValidation", err)
	}
	// Missing task -> ErrNotFound.
	if _, err := d.UpdateTaskEngagementPreStart(999999999, TaskEngagementPatch{EngagementMode: strPtr(EngagementModePentest)}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing task: got %v, want ErrNotFound", err)
	}
	// Pentest -> bounty without campaign_id -> ErrValidation.
	if _, err := d.UpdateTaskEngagementPreStart(preTask.ID, TaskEngagementPatch{EngagementMode: strPtr(EngagementModeBounty)}); !errors.Is(err, ErrValidation) {
		t.Fatalf("pentest->bounty without campaign: got %v, want ErrValidation", err)
	}
	// Pentest -> bounty with campA + overrides -> creates state with fresh Pol A v2 snapshot!
	updated, err := d.UpdateTaskEngagementPreStart(preTask.ID, TaskEngagementPatch{
		EngagementMode:     strPtr(EngagementModeBounty),
		CampaignIDSet:      true,
		CampaignID:         int64Ptr(campA.ID),
		TaskBudgetOverride: &TaskBudgetCaps{TimeSeconds: int64Ptr(450)},
		StagnationOverride: &StagnationPatch{Enabled: boolPtr(false)},
	})
	if err != nil {
		t.Fatalf("pentest->bounty: %v", err)
	}
	if updated.EngagementMode != EngagementModeBounty || updated.CampaignID == nil || *updated.CampaignID != campA.ID {
		t.Fatalf("updated task mismatch: %+v", updated)
	}
	preState, err := d.GetTaskCampaignState(preTask.ID)
	if err != nil {
		t.Fatalf("state after pentest->bounty: %v", err)
	}
	if preState.PolicySnapshot.Name != "Pol A v2" || preState.EffectiveBudget.TimeSeconds != 450 || preState.EffectiveBudget.MaxTokens != 10000 || preState.EffectiveStagnation.Enabled {
		t.Fatalf("unexpected state after pentest->bounty: %+v", preState)
	}

	// Bounty -> campaign_id=null -> ErrValidation.
	if _, err := d.UpdateTaskEngagementPreStart(preTask.ID, TaskEngagementPatch{
		CampaignIDSet: true,
		CampaignID:    nil,
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("bounty with campaign_id=null: got %v, want ErrValidation", err)
	}

	// Bounty partial patch on same campaign preserves previous override (TimeSeconds=450) and adds MaxTokens=0 (unlimited).
	if _, err := d.UpdateTaskEngagementPreStart(preTask.ID, TaskEngagementPatch{
		TaskBudgetOverride: &TaskBudgetCaps{MaxTokens: int64Ptr(0)},
	}); err != nil {
		t.Fatalf("bounty partial patch: %v", err)
	}
	preState, err = d.GetTaskCampaignState(preTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	if preState.EffectiveBudget.TimeSeconds != 450 || preState.EffectiveBudget.MaxTokens != 0 {
		t.Fatalf("partial patch did not merge cleanly: %+v", preState.EffectiveBudget)
	}

	// Bounty -> switch to campB -> fresh snapshot of Pol B v1 and campB defaults.
	if _, err := d.UpdateTaskEngagementPreStart(preTask.ID, TaskEngagementPatch{
		CampaignIDSet: true,
		CampaignID:    int64Ptr(campB.ID),
	}); err != nil {
		t.Fatalf("switch campaign to campB: %v", err)
	}
	preState, err = d.GetTaskCampaignState(preTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	if preState.CampaignID != campB.ID || preState.ProgramID != progB.ID || preState.PolicySnapshot.Name != "Pol B v1" || preState.EffectiveBudget.TimeSeconds != 900 {
		t.Fatalf("unexpected state after switching to campB: %+v", preState)
	}

	// Bounty -> pentest keeping campaign_id -> deletes task_campaign_state, keeps campaign_id=campB.
	updated, err = d.UpdateTaskEngagementPreStart(preTask.ID, TaskEngagementPatch{
		EngagementMode: strPtr(EngagementModePentest),
	})
	if err != nil {
		t.Fatalf("bounty->pentest keeping campaign_id: %v", err)
	}
	if updated.EngagementMode != EngagementModePentest || updated.CampaignID == nil || *updated.CampaignID != campB.ID {
		t.Fatalf("expected pentest keeping campB, got %+v", updated)
	}
	if _, err := d.GetTaskCampaignState(preTask.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("state must be deleted after bounty->pentest, got err=%v", err)
	}

	// Pentest -> redteam clearing campaign_id to null.
	updated, err = d.UpdateTaskEngagementPreStart(preTask.ID, TaskEngagementPatch{
		EngagementMode: strPtr(EngagementModeRedteam),
		CampaignIDSet:  true,
		CampaignID:     nil,
	})
	if err != nil {
		t.Fatalf("pentest->redteam clear campaign: %v", err)
	}
	if updated.EngagementMode != EngagementModeRedteam || updated.CampaignID != nil {
		t.Fatalf("expected redteam with nil campaign, got %+v", updated)
	}

	// Terminal task (done) even without first_run_at -> 409 Conflict!
	if err := d.SetStatus(preTask.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpdateTaskEngagementPreStart(preTask.ID, TaskEngagementPatch{
		EngagementMode: strPtr(EngagementModePentest),
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("edit terminal task: got %v, want ErrConflict", err)
	}
}
