package db

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// =====================================================================
// Pure unit tests (no PostgreSQL required)
// =====================================================================

func TestComputeCostUSDAndBudgetErrors(t *testing.T) {
	t.Parallel()

	pricing := BudgetPricing{
		InputUSDPerMillion:      3.0,
		OutputUSDPerMillion:     15.0,
		CacheReadUSDPerMillion:  0.3,
		CacheWriteUSDPerMillion: 3.75,
	}

	// 1M input ($3) + 500k output ($7.5) + 2M cache_read ($0.6) + 400k cache_write ($1.5) = $12.6
	got := ComputeCostUSD(pricing, 1_000_000, 500_000, 2_000_000, 400_000)
	want := 12.6
	if math.Abs(got-want) > 1e-9 {
		t.Fatalf("ComputeCostUSD = %.10f, want %.10f", got, want)
	}

	// Small token counts retain sub-cent precision compatible with NUMERIC(18,8).
	small := ComputeCostUSD(pricing, 1234, 567, 89, 12)
	wantSmall := (1234*3.0 + 567*15.0 + 89*0.3 + 12*3.75) / 1_000_000.0
	if math.Abs(small-wantSmall) > 1e-12 {
		t.Fatalf("ComputeCostUSD small = %.12f, want %.12f", small, wantSmall)
	}

	// Negative token inputs are safely clamped to 0.
	if neg := ComputeCostUSD(pricing, -100, -50, -10, -5); neg != 0 {
		t.Fatalf("ComputeCostUSD negative tokens = %v, want 0", neg)
	}

	// Zero pricing yields 0 cost.
	if zero := ComputeCostUSD(BudgetPricing{}, 1_000_000, 1_000_000, 1_000_000, 1_000_000); zero != 0 {
		t.Fatalf("ComputeCostUSD zero pricing = %v, want 0", zero)
	}

	// normalizeCostNumeric preserves exact values and prevents tiny positive
	// reservations from truncating to 0.
	v, s := normalizeCostNumeric(0.001, true)
	if math.Abs(v-0.001) > 1e-12 || s != "0.00100000" {
		t.Fatalf("normalizeCostNumeric(0.001) = (%v, %q), want (0.001, 0.00100000)", v, s)
	}
	vTiny, sTiny := normalizeCostNumeric(1e-10, true)
	if vTiny != 1e-8 || sTiny != "0.00000001" {
		t.Fatalf("normalizeCostNumeric(1e-10, conservative) = (%v, %q), want (1e-8, 0.00000001)", vTiny, sTiny)
	}

	// ErrBudgetExceeded typing and StopReason helpers.
	be := &ErrBudgetExceeded{
		Scope:      BudgetScopeCampaign,
		Reason:     StopReasonCampaignBudgetTokensExhausted,
		CampaignID: 7,
		TaskID:     42,
		Detail:     "exhausted",
	}
	if !errors.Is(be, ErrBudget) || !IsBudgetExceeded(be) {
		t.Fatalf("ErrBudgetExceeded failed errors.Is/IsBudgetExceeded")
	}
	if ScopeForStopReason(StopReasonCampaignBudgetCostExhausted) != BudgetScopeCampaign {
		t.Fatalf("expected campaign scope for %s", StopReasonCampaignBudgetCostExhausted)
	}
	if ScopeForStopReason(StopReasonBudgetTokensExhausted) != BudgetScopeTask {
		t.Fatalf("expected task scope for %s", StopReasonBudgetTokensExhausted)
	}
	if IsValidStopReason("budget_requests_exhausted") || IsValidStopReason("campaign_budget_requests_exhausted") {
		t.Fatal("request-based stop reasons must NOT exist in P0")
	}
	for _, valid := range []string{
		StopReasonBudgetTimeExhausted,
		StopReasonBudgetTokensExhausted,
		StopReasonBudgetCostExhausted,
		StopReasonStagnated,
		StopReasonCampaignBudgetTimeExhausted,
		StopReasonCampaignBudgetTokensExhausted,
		StopReasonCampaignBudgetCostExhausted,
	} {
		if !IsValidStopReason(valid) {
			t.Fatalf("expected valid stop reason %q", valid)
		}
	}
}

// =====================================================================
// Integration tests (PostgreSQL via ARTEX_PG_DSN)
// =====================================================================

type budgetFixture struct {
	d        *DB
	company  int64
	program  *Program
	policy   *Policy
	campaign *Campaign
}

func setupBudgetFixture(t *testing.T, d *DB, budget Budget, defaultTaskBudget *TaskBudget) *budgetFixture {
	t.Helper()
	suffix := time.Now().UnixNano()
	coID, _, err := d.Companies().UpsertCompany(fmt.Sprintf("T8 Budget Co %d", suffix), "")
	if err != nil {
		t.Fatalf("UpsertCompany: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Companies().DeleteCompanyWithAssets(coID, true) })

	prog, err := d.CreateProgram(ProgramCreateInput{
		CompanyID: coID,
		Name:      fmt.Sprintf("T8 Budget Prog %d", suffix),
	})
	if err != nil {
		t.Fatalf("CreateProgram: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteProgram(prog.ID) })

	pol, err := d.CreatePolicy(prog.ID, PolicyInput{Name: "T8 Budget Policy"})
	if err != nil {
		t.Fatalf("CreatePolicy: %v", err)
	}
	t.Cleanup(func() { _ = d.DeletePolicy(pol.ID) })

	camp, err := d.CreateCampaign(CampaignCreateInput{
		ProgramID:         prog.ID,
		PolicyID:          pol.ID,
		Name:              fmt.Sprintf("T8 Budget Camp %d", suffix),
		Budget:            budget,
		DefaultTaskBudget: defaultTaskBudget,
	})
	if err != nil {
		t.Fatalf("CreateCampaign: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteCampaign(camp.ID) })

	return &budgetFixture{d: d, company: coID, program: prog, policy: pol, campaign: camp}
}

func createBountyTaskForFixture(t *testing.T, f *budgetFixture, name string, override *TaskBudgetPatch) *Task {
	t.Helper()
	cid := f.campaign.ID
	task, err := f.d.CreateTaskWithOptions(name, "find vulns", TaskCreateOptions{
		Name:               name,
		EngagementMode:     EngagementModeBounty,
		CampaignID:         &cid,
		TaskBudgetOverride: override,
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions(%s): %v", name, err)
	}
	t.Cleanup(func() { _ = f.d.DeleteTask(task.ID) })
	return task
}

func TestReserveSettleReleaseAndCaps(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	ctx := context.Background()
	pricing := BudgetPricing{
		InputUSDPerMillion:      10.0,
		OutputUSDPerMillion:     20.0,
		CacheReadUSDPerMillion:  1.0,
		CacheWriteUSDPerMillion: 12.0,
	}
	f := setupBudgetFixture(t, d, Budget{
		TimeSeconds: 3600,
		MaxTokens:   1000,
		MaxCostUSD:  0.10,
		Pricing:     pricing,
	}, &TaskBudget{
		MaxTokens:  600,
		MaxCostUSD: 0.05,
	})

	taskA := createBountyTaskForFixture(t, f, "T8 Task A", nil)
	taskB := createBountyTaskForFixture(t, f, "T8 Task B (uncapped locally)", &TaskBudgetPatch{
		MaxTokens:  int64Ptr(0),
		MaxCostUSD: floatPtr(0),
	})

	// Insert massive fake llm_usage rows to prove llm_usage is NEVER used for hard caps.
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatalf("EnsureLLMUsageTable: %v", err)
	}
	if err := d.InsertLLMUsage(&LLMUsage{
		TaskID:        fmt.Sprintf("%d", taskA.ID),
		ExplorationID: taskA.ExplorationID,
		Worker:        "worker",
		Model:         "fake",
		InputTokens:   999_999_999,
		OutputTokens:  999_999_999,
		Status:        "ok",
	}); err != nil {
		t.Fatalf("InsertLLMUsage: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id = $1`, fmt.Sprintf("%d", taskA.ID)) })

	// 1. Reserve on taskA succeeds (400 tokens, $0.02) and increments both campaign & task reserved counters.
	res1, err := d.ReserveLLMBudget(ctx, taskA.ID, "worker", 400, 0.02)
	if err != nil {
		t.Fatalf("ReserveLLMBudget res1: %v", err)
	}
	if res1.ID <= 0 || res1.CampaignID != f.campaign.ID || res1.Status != BudgetReservationStatusReserved {
		t.Fatalf("unexpected res1: %+v", res1)
	}
	campSnap, err := d.BudgetUsageForCampaign(ctx, f.campaign.ID)
	if err != nil {
		t.Fatalf("BudgetUsageForCampaign: %v", err)
	}
	if campSnap.TokensReserved != 400 || campSnap.TokensConsumed != 0 || *campSnap.TokensRemaining != 600 {
		t.Fatalf("unexpected campSnap after reserve: %+v", campSnap)
	}
	taskSnap, err := d.BudgetUsageForTask(ctx, taskA.ID)
	if err != nil {
		t.Fatalf("BudgetUsageForTask: %v", err)
	}
	if taskSnap.TokensReserved != 400 || taskSnap.TokensConsumed != 0 || *taskSnap.TokensRemaining != 200 {
		t.Fatalf("unexpected taskSnap after reserve: %+v", taskSnap)
	}

	// 2. Trying to reserve another 300 tokens on taskA hits TASK cap (400+300=700 > 600), not campaign (700 <= 1000).
	_, err = d.ReserveLLMBudget(ctx, taskA.ID, "planner", 300, 0.005)
	var be *ErrBudgetExceeded
	if !errors.As(err, &be) || be.Scope != BudgetScopeTask || be.Reason != StopReasonBudgetTokensExhausted {
		t.Fatalf("expected task tokens ErrBudgetExceeded, got %v", err)
	}

	// 3. Trying to reserve $0.04 on taskA hits TASK cost cap (0.02+0.04=0.06 > 0.05).
	_, err = d.ReserveLLMBudget(ctx, taskA.ID, "planner", 100, 0.04)
	if !errors.As(err, &be) || be.Scope != BudgetScopeTask || be.Reason != StopReasonBudgetCostExhausted {
		t.Fatalf("expected task cost ErrBudgetExceeded, got %v", err)
	}

	// 4. UpdateCampaign budget reduction below consumed+reserved MUST fail with ErrConflict!
	if _, err := d.UpdateCampaign(f.campaign.ID, CampaignPatch{
		Budget: &Budget{TimeSeconds: 3600, MaxTokens: 399, MaxCostUSD: 0.10, Pricing: pricing},
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict reducing max_tokens below reserved, got %v", err)
	}
	if _, err := d.UpdateCampaign(f.campaign.ID, CampaignPatch{
		Budget: &Budget{TimeSeconds: 3600, MaxTokens: 1000, MaxCostUSD: 0.01, Pricing: pricing},
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict reducing max_cost_usd below reserved, got %v", err)
	}

	// 5. Settle res1 with actual < reserved (150 tokens, $0.005): surplus released, consumed = actual.
	exhausted, err := d.SettleLLMBudget(ctx, res1.ID, 150, 0.005)
	if err != nil {
		t.Fatalf("SettleLLMBudget res1: %v", err)
	}
	if len(exhausted) != 0 {
		t.Fatalf("expected no exhaustion after res1 settle, got %v", exhausted)
	}
	// Idempotent second settle and release after settle must be no-ops.
	if ex2, err := d.SettleLLMBudget(ctx, res1.ID, 500, 0.50); err != nil || len(ex2) != 0 {
		t.Fatalf("second settle should be no-op: ex=%v err=%v", ex2, err)
	}
	if err := d.ReleaseLLMBudget(ctx, res1.ID); err != nil {
		t.Fatalf("release after settle should be no-op: %v", err)
	}
	campSnap, _ = d.BudgetUsageForCampaign(ctx, f.campaign.ID)
	if campSnap.TokensReserved != 0 || campSnap.TokensConsumed != 150 || math.Abs(campSnap.CostReserved) > 1e-9 || math.Abs(campSnap.CostConsumed-0.005) > 1e-9 {
		t.Fatalf("unexpected campSnap after settle: %+v", campSnap)
	}

	// 6. Reserve on taskB (uncapped locally: task cap 0) -> Release -> counters return cleanly to 0.
	res2, err := d.ReserveLLMBudget(ctx, taskB.ID, "worker", 700, 0.05)
	if err != nil {
		t.Fatalf("ReserveLLMBudget res2 on taskB: %v", err)
	}
	if err := d.ReleaseLLMBudget(ctx, res2.ID); err != nil {
		t.Fatalf("ReleaseLLMBudget res2: %v", err)
	}
	// Second release is idempotent; settle after release is no-op.
	if err := d.ReleaseLLMBudget(ctx, res2.ID); err != nil {
		t.Fatalf("second release should be no-op: %v", err)
	}
	if ex, err := d.SettleLLMBudget(ctx, res2.ID, 100, 0.01); err != nil || len(ex) != 0 {
		t.Fatalf("settle after release should be no-op: ex=%v err=%v", ex, err)
	}
	campSnap, _ = d.BudgetUsageForCampaign(ctx, f.campaign.ID)
	if campSnap.TokensReserved != 0 || campSnap.TokensConsumed != 150 {
		t.Fatalf("unexpected campSnap after release: %+v", campSnap)
	}

	// 7. Overrun on settle (actual > reserved): charges actual to consumed and NEVER makes reserved negative!
	res3, err := d.ReserveLLMBudget(ctx, taskB.ID, "worker", 100, 0.005)
	if err != nil {
		t.Fatalf("ReserveLLMBudget res3: %v", err)
	}
	exhausted, err = d.SettleLLMBudget(ctx, res3.ID, 900, 0.095)
	if err != nil {
		t.Fatalf("SettleLLMBudget res3 overrun: %v", err)
	}
	// Campaign consumed = 150+900 = 1050 >= 1000 AND cost = 0.005+0.095 = 0.10 >= 0.10.
	if len(exhausted) != 2 || exhausted[0] != StopReasonCampaignBudgetTokensExhausted || exhausted[1] != StopReasonCampaignBudgetCostExhausted {
		t.Fatalf("expected campaign tokens+cost exhausted, got %v", exhausted)
	}
	campSnap, _ = d.BudgetUsageForCampaign(ctx, f.campaign.ID)
	if campSnap.TokensReserved != 0 || campSnap.TokensConsumed != 1050 || campSnap.CostReserved != 0 || math.Abs(campSnap.CostConsumed-0.10) > 1e-8 {
		t.Fatalf("unexpected campSnap after overrun settle: %+v", campSnap)
	}
	taskBSnap, _ := d.BudgetUsageForTask(ctx, taskB.ID)
	if taskBSnap.TokensReserved != 0 || taskBSnap.TokensConsumed != 900 || taskBSnap.TokensRemaining != nil {
		t.Fatalf("unexpected taskBSnap after overrun settle: %+v", taskBSnap)
	}

	// 8. Subsequent reserve on taskB (and taskA) is denied with campaign scope.
	_, err = d.ReserveLLMBudget(ctx, taskB.ID, "worker", 10, 0.001)
	if !errors.As(err, &be) || be.Scope != BudgetScopeCampaign || be.Reason != StopReasonCampaignBudgetTokensExhausted {
		t.Fatalf("expected campaign tokens exhausted after overrun, got %v", err)
	}
}

func TestReserveLLMBudgetConcurrencyNoOversubscribeNoDeadlock(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	ctx := context.Background()
	pricing := BudgetPricing{InputUSDPerMillion: 1.0, OutputUSDPerMillion: 1.0}
	// Exact pool for 10 reservations of 100 tokens each ($0.001 each).
	f := setupBudgetFixture(t, d, Budget{
		TimeSeconds: 3600,
		MaxTokens:   1000,
		MaxCostUSD:  0.010,
		Pricing:     pricing,
	}, nil)

	task1 := createBountyTaskForFixture(t, f, "T8 Conc Task 1", nil)
	task2 := createBountyTaskForFixture(t, f, "T8 Conc Task 2", nil)

	const workers = 24
	var (
		succeeded atomic.Int64
		denied    atomic.Int64
		otherErr  atomic.Int64
		resMu     sync.Mutex
		resIDs    []int64
		wg        sync.WaitGroup
	)

	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		tid := task1.ID
		if i%2 == 1 {
			tid = task2.ID
		}
		wg.Add(1)
		go func(idx int, taskID int64) {
			defer wg.Done()
			<-start
			res, rErr := d.ReserveLLMBudget(ctx, taskID, fmt.Sprintf("w%d", idx), 100, 0.001)
			if rErr == nil {
				succeeded.Add(1)
				resMu.Lock()
				resIDs = append(resIDs, res.ID)
				resMu.Unlock()
				return
			}
			if IsBudgetExceeded(rErr) {
				denied.Add(1)
				return
			}
			otherErr.Add(1)
			t.Errorf("worker %d unexpected reserve err: %v", idx, rErr)
		}(i, tid)
	}
	close(start)
	wg.Wait()

	if otherErr.Load() != 0 {
		t.Fatalf("unexpected non-budget errors: %d", otherErr.Load())
	}
	if succeeded.Load() != 10 || denied.Load() != workers-10 {
		t.Fatalf("concurrent reservations: succeeded=%d denied=%d, want 10 and %d", succeeded.Load(), denied.Load(), workers-10)
	}

	campSnap, err := d.BudgetUsageForCampaign(ctx, f.campaign.ID)
	if err != nil {
		t.Fatalf("BudgetUsageForCampaign: %v", err)
	}
	if campSnap.TokensReserved != 1000 || campSnap.TokensConsumed != 0 || math.Abs(campSnap.CostReserved-0.010) > 1e-9 {
		t.Fatalf("pool counters after concurrent reserve: %+v", campSnap)
	}

	// Concurrently settle half and release half while another goroutine tries UpdateCampaign.
	var wg2 sync.WaitGroup
	for i, rid := range resIDs {
		wg2.Add(1)
		go func(idx int, id int64) {
			defer wg2.Done()
			if idx%2 == 0 {
				if _, err := d.SettleLLMBudget(ctx, id, 60, 0.0006); err != nil {
					t.Errorf("settle %d failed: %v", id, err)
				}
			} else {
				if err := d.ReleaseLLMBudget(ctx, id); err != nil {
					t.Errorf("release %d failed: %v", id, err)
				}
			}
		}(i, rid)
	}
	wg2.Add(1)
	go func() {
		defer wg2.Done()
		// Top up campaign concurrently to exercise lock ordering with Reserve/Settle/Release.
		_, _ = d.UpdateCampaign(f.campaign.ID, CampaignPatch{
			Budget: &Budget{TimeSeconds: 3600, MaxTokens: 1500, MaxCostUSD: 0.020, Pricing: pricing},
		})
	}()
	wg2.Wait()

	// All reservations must be cleared (reserved == 0, consumed == 5*60 = 300, cost == 5*0.0006 = 0.003).
	campSnap, err = d.BudgetUsageForCampaign(ctx, f.campaign.ID)
	if err != nil {
		t.Fatalf("BudgetUsageForCampaign post-settle: %v", err)
	}
	if campSnap.TokensReserved != 0 || campSnap.TokensConsumed != 300 || math.Abs(campSnap.CostReserved) > 1e-9 || math.Abs(campSnap.CostConsumed-0.003) > 1e-8 {
		t.Fatalf("unexpected post-settle counters: %+v", campSnap)
	}
	var stuckCount int
	if err := d.QueryRow(`SELECT COUNT(*) FROM llm_budget_reservations WHERE campaign_id = $1 AND status = 'reserved'`, f.campaign.ID).Scan(&stuckCount); err != nil {
		t.Fatal(err)
	}
	if stuckCount != 0 {
		t.Fatalf("found %d stuck reserved rows", stuckCount)
	}
}

func TestExpireStaleReservations(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	ctx := context.Background()
	f := setupBudgetFixture(t, d, Budget{
		TimeSeconds: 3600,
		MaxTokens:   5000,
		MaxCostUSD:  1.0,
		Pricing:     BudgetPricing{InputUSDPerMillion: 10.0},
	}, nil)
	task := createBountyTaskForFixture(t, f, "T8 Stale Res Task", nil)

	staleRes, err := d.ReserveLLMBudget(ctx, task.ID, "worker", 300, 0.03)
	if err != nil {
		t.Fatal(err)
	}
	freshRes, err := d.ReserveLLMBudget(ctx, task.ID, "planner", 200, 0.02)
	if err != nil {
		t.Fatal(err)
	}
	settledRes, err := d.ReserveLLMBudget(ctx, task.ID, "worker", 100, 0.01)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SettleLLMBudget(ctx, settledRes.ID, 80, 0.008); err != nil {
		t.Fatal(err)
	}
	releasedRes, err := d.ReserveLLMBudget(ctx, task.ID, "worker", 50, 0.005)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.ReleaseLLMBudget(ctx, releasedRes.ID); err != nil {
		t.Fatal(err)
	}

	// Backdate staleRes, settledRes, and releasedRes by 2 hours; leave freshRes recent.
	if _, err := d.Exec(`UPDATE llm_budget_reservations SET created_at = now() - interval '2 hours' WHERE id IN ($1, $2, $3)`,
		staleRes.ID, settledRes.ID, releasedRes.ID); err != nil {
		t.Fatal(err)
	}

	expired, err := d.ExpireStaleReservations(ctx, 15*time.Minute)
	if err != nil {
		t.Fatalf("ExpireStaleReservations: %v", err)
	}
	if expired != 1 {
		t.Fatalf("expired = %d, want 1", expired)
	}

	// Verify statuses: only staleRes changed to released; freshRes stays reserved; settledRes stays settled.
	checkStatus := func(id int64, want string) {
		t.Helper()
		var st string
		if err := d.QueryRow(`SELECT status FROM llm_budget_reservations WHERE id = $1`, id).Scan(&st); err != nil {
			t.Fatal(err)
		}
		if st != want {
			t.Fatalf("reservation %d status=%q, want %q", id, st, want)
		}
	}
	checkStatus(staleRes.ID, BudgetReservationStatusReleased)
	checkStatus(freshRes.ID, BudgetReservationStatusReserved)
	checkStatus(settledRes.ID, BudgetReservationStatusSettled)
	checkStatus(releasedRes.ID, BudgetReservationStatusReleased)

	// Counters must reflect ONLY freshRes reserved (200 / $0.02) and settledRes consumed (80 / $0.008).
	campSnap, _ := d.BudgetUsageForCampaign(ctx, f.campaign.ID)
	if campSnap.TokensReserved != 200 || campSnap.TokensConsumed != 80 || math.Abs(campSnap.CostReserved-0.02) > 1e-8 || math.Abs(campSnap.CostConsumed-0.008) > 1e-8 {
		t.Fatalf("unexpected campSnap after ExpireStaleReservations: %+v", campSnap)
	}
	taskSnap, _ := d.BudgetUsageForTask(ctx, task.ID)
	if taskSnap.TokensReserved != 200 || taskSnap.TokensConsumed != 80 || math.Abs(taskSnap.CostReserved-0.02) > 1e-8 || math.Abs(taskSnap.CostConsumed-0.008) > 1e-8 {
		t.Fatalf("unexpected taskSnap after ExpireStaleReservations: %+v", taskSnap)
	}
}

func TestStopTaskCampaignCASStopCampaignActiveTasksAndCampaignClock(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	ctx := context.Background()
	f := setupBudgetFixture(t, d, Budget{
		TimeSeconds: 3600,
		MaxTokens:   10000,
	}, nil)

	active1 := createBountyTaskForFixture(t, f, "T8 Active 1", nil)
	active2 := createBountyTaskForFixture(t, f, "T8 Active 2", nil)
	pausedTask := createBountyTaskForFixture(t, f, "T8 Paused", nil)
	unstartedTask := createBountyTaskForFixture(t, f, "T8 Unstarted", nil)
	timedOutTask := createBountyTaskForFixture(t, f, "T8 TimedOut", nil)

	// Also link a pentest task to the same campaign (metadata only).
	cid := f.campaign.ID
	pentestTask, err := d.CreateTaskWithOptions("T8 Pentest Linked", "flag", TaskCreateOptions{
		EngagementMode: EngagementModePentest,
		CampaignID:     &cid,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(pentestTask.ID) })

	// 1. StampFirstRun on active1 atomically initializes campaign clock_started_at.
	if _, err := d.StampFirstRun(active1.ID, 0); err != nil {
		t.Fatalf("StampFirstRun active1: %v", err)
	}
	snap1, err := d.BudgetUsageForCampaign(ctx, f.campaign.ID)
	if err != nil || snap1.ClockStartedAt == nil {
		t.Fatalf("expected clock_started_at after first bounty StampFirstRun: snap=%+v err=%v", snap1, err)
	}
	firstClock := *snap1.ClockStartedAt

	// Starting active2 later must NOT overwrite clock_started_at.
	time.Sleep(20 * time.Millisecond)
	if _, err := d.StampFirstRun(active2.ID, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := d.StampFirstRun(pausedTask.ID, 0); err != nil {
		t.Fatal(err)
	}
	if err := d.SetPaused(pausedTask.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.StampFirstRun(timedOutTask.ID, 10); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetTerminalStatusGuarded(timedOutTask.ID, "timeout"); err != nil {
		t.Fatal(err)
	}
	snap2, _ := d.BudgetUsageForCampaign(ctx, f.campaign.ID)
	if snap2.ClockStartedAt == nil || !snap2.ClockStartedAt.Equal(firstClock) {
		t.Fatalf("campaign clock changed on second task start: before=%v after=%v", firstClock, snap2.ClockStartedAt)
	}

	// 2. StopTaskCampaign on an already-timeout task MUST lose CAS (legacy timeout stays).
	won, _, _, err := d.StopTaskCampaign(ctx, timedOutTask.ID, StopReasonBudgetTimeExhausted, nil)
	if err != nil || won {
		t.Fatalf("StopTaskCampaign on timeout task: won=%v err=%v, want false/nil", won, err)
	}
	if pt, _ := d.GetTask(timedOutTask.ID); pt == nil || pt.Status != "timeout" {
		t.Fatalf("timeout task status mutated: %+v", pt)
	}

	// 3. Concurrent CAS race on active1: exactly ONE goroutine wins; first reason persists; 1 history row.
	var wins atomic.Int64
	var wg sync.WaitGroup
	reasons := []string{StopReasonBudgetTokensExhausted, StopReasonBudgetCostExhausted, StopReasonBudgetTimeExhausted}
	start := make(chan struct{})
	for i := 0; i < 6; i++ {
		wg.Add(1)
		r := reasons[i%len(reasons)]
		go func(reason string) {
			defer wg.Done()
			<-start
			w, _, _, sErr := d.StopTaskCampaign(ctx, active1.ID, reason, map[string]any{"src": "race"})
			if sErr != nil {
				t.Errorf("StopTaskCampaign err: %v", sErr)
				return
			}
			if w {
				wins.Add(1)
			}
		}(r)
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("expected exactly 1 CAS winner on active1, got %d", wins.Load())
	}
	st1, err := d.GetTaskCampaignState(active1.ID)
	if err != nil || st1.StopReason == "" || st1.StoppedAt == nil {
		t.Fatalf("active1 state after CAS: %+v err=%v", st1, err)
	}
	pt1, _ := d.GetTask(active1.ID)
	if pt1 == nil || pt1.Status != "done" || pt1.CompletedAt == nil {
		t.Fatalf("active1 task after CAS: %+v", pt1)
	}
	stops1, err := d.ListTaskCampaignStops(active1.ID)
	if err != nil || len(stops1) != 1 || stops1[0].StopReason != st1.StopReason {
		t.Fatalf("active1 stops history: %+v err=%v", stops1, err)
	}

	// 4. StopCampaignActiveTasks stops ONLY remaining eligible active bounty tasks (active2),
	// skipping active1 (already done), pausedTask (paused), unstartedTask (no first_run_at),
	// timedOutTask (timeout), and pentestTask (pentest).
	stoppedIDs, err := d.StopCampaignActiveTasks(ctx, f.campaign.ID, StopReasonCampaignBudgetTimeExhausted, map[string]any{"trigger": "test"})
	if err != nil {
		t.Fatalf("StopCampaignActiveTasks: %v", err)
	}
	if len(stoppedIDs) != 1 || stoppedIDs[0] != active2.ID {
		t.Fatalf("StopCampaignActiveTasks = %v, want [%d]", stoppedIDs, active2.ID)
	}
	// Idempotent second call returns empty.
	stoppedAgain, err := d.StopCampaignActiveTasks(ctx, f.campaign.ID, StopReasonCampaignBudgetTokensExhausted, nil)
	if err != nil || len(stoppedAgain) != 0 {
		t.Fatalf("second StopCampaignActiveTasks = %v err=%v, want []", stoppedAgain, err)
	}

	// Verify active2 got campaign stop reason and status=done, while others stayed untouched.
	if st2, _ := d.GetTaskCampaignState(active2.ID); st2 == nil || st2.StopReason != StopReasonCampaignBudgetTimeExhausted {
		t.Fatalf("active2 state = %+v", st2)
	}
	if pPaused, _ := d.GetTask(pausedTask.ID); pPaused == nil || IsTerminal(pPaused.Status) || !pPaused.Paused {
		t.Fatalf("paused task must not be stopped while paused: %+v", pPaused)
	}
	if pUnstarted, _ := d.GetTask(unstartedTask.ID); pUnstarted == nil || IsTerminal(pUnstarted.Status) {
		t.Fatalf("unstarted task must not be stopped: %+v", pUnstarted)
	}
	if pPentest, _ := d.GetTask(pentestTask.ID); pPentest == nil || IsTerminal(pPentest.Status) {
		t.Fatalf("pentest task must not be stopped by campaign stop: %+v", pPentest)
	}
}
