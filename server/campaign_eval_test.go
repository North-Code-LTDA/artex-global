package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"iter"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func TestCampaignEvalProductionIntervalConstant(t *testing.T) {
	t.Parallel()
	if campaignEvalInterval != 5*time.Second {
		t.Fatalf("campaignEvalInterval = %s, want 5s", campaignEvalInterval)
	}
}

func setupEvalCampaignFixture(t *testing.T, m *Manager, budget db.Budget, defaultTaskBudget *db.TaskBudget) (campaignID int64) {
	t.Helper()
	suffix := time.Now().UnixNano()
	coID, _, err := m.pg.Companies().UpsertCompany(fmt.Sprintf("T8 Eval Co %d", suffix), "")
	if err != nil {
		t.Fatalf("UpsertCompany: %v", err)
	}
	t.Cleanup(func() { _, _ = m.pg.Companies().DeleteCompanyWithAssets(coID, true) })

	prog, err := m.pg.CreateProgram(db.ProgramCreateInput{
		CompanyID: coID,
		Name:      fmt.Sprintf("T8 Eval Prog %d", suffix),
	})
	if err != nil {
		t.Fatalf("CreateProgram: %v", err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProgram(prog.ID) })

	pol, err := m.pg.CreatePolicy(prog.ID, db.PolicyInput{
		Name: "T8 Eval Policy",
		Exclusions: []db.PolicyExclusion{
			{Type: "other", Value: "TOP_SECRET_POLICY_EXCLUSION_TEXT_DO_NOT_LOG"},
		},
	})
	if err != nil {
		t.Fatalf("CreatePolicy: %v", err)
	}
	t.Cleanup(func() { _ = m.pg.DeletePolicy(pol.ID) })

	camp, err := m.pg.CreateCampaign(db.CampaignCreateInput{
		ProgramID:         prog.ID,
		PolicyID:          pol.ID,
		Name:              fmt.Sprintf("T8 Eval Camp %d", suffix),
		Budget:            budget,
		DefaultTaskBudget: defaultTaskBudget,
	})
	if err != nil {
		t.Fatalf("CreateCampaign: %v", err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteCampaign(camp.ID) })
	return camp.ID
}

func TestCampaignEvalSharedTimeStopsAllActiveTasksAndCleansIntents(t *testing.T) {
	m, err := NewManager(testTempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	prevResolve := agent.ToolResolve
	prevAugment := agent.ToolAugment
	t.Cleanup(func() {
		agent.ToolResolve = prevResolve
		agent.ToolAugment = prevAugment
	})
	agent.ToolResolve = nil
	agent.ToolAugment = nil

	// Capture log output to verify structured IDs/mode/reason without policy text.
	// Use a mutex-protected writer because other goroutines/tests may log concurrently.
	logBuf := &lockedLogBuffer{}
	prevLogOut := log.Writer()
	log.SetOutput(logBuf)
	t.Cleanup(func() { log.SetOutput(prevLogOut) })

	// Campaign shared hard time budget = 60s; the evaluator clock is advanced
	// deterministically after both tasks are active (no wall-clock race under -race).
	campID := setupEvalCampaignFixture(t, m, db.Budget{
		TimeSeconds: 60,
		MaxTokens:   1_000_000,
	}, nil)

	task1, err := m.CreateTaskWithOptions("bounty camp time 1", "hunt 1", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeBounty,
		CampaignID:     &campID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task1.ID, DeleteTaskOptions{}) })

	task2, err := m.CreateTaskWithOptions("bounty camp time 2", "hunt 2", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeBounty,
		CampaignID:     &campID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task2.ID, DeleteTaskOptions{}) })

	// Limit to 1 worker slot so intent1 is actively running when the shared 1s
	// campaign clock expires while intent2 sits unclaimed in the frontier and
	// must NEVER be claimed after campaign stop.
	prevWorkers := m.Workers()
	if err := m.SetWorkers(1); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.SetWorkers(prevWorkers) })

	// Seed an open intent on task1 so the worker claims it and blocks mid-flight until cancelled!
	intent1ID, err := task1.Store.AddIntent(map[string]any{"summary": "long running probe"}, 9, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	// Seed a lower-priority open intent that stays queued behind intent1 and must
	// NEVER be claimed after campaign stop.
	intent2ID, err := task1.Store.AddIntent(map[string]any{"summary": "must not claim after stop"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	e := NewEngine(m)
	e.debounce = 20 * time.Millisecond
	e.SetCampaignEvalInterval(25 * time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		e.CampaignEvaluator().Wait()
		e.StopTask(task1.ID)
		e.StopTask(task2.ID)
	})

	workerStarted := make(chan struct{}, 1)
	var workerCancelCode atomic.Value
	blockingWorkerProv := &blockingCancelProvider{
		onStart: func() {
			select {
			case workerStarted <- struct{}{}:
			default:
			}
		},
		onCancel: func(c context.Context) {
			if code, _, _, ok := agent.AbortReason(c); ok {
				workerCancelCode.Store(code)
			}
		},
	}

	plannerProv := &scriptedProvider{
		step: func(call int, _ llm.CompletionRequest) []llm.StreamEvent {
			return textEndTurnEvents("planning")
		},
	}

	pl := agent.NewPlanner(plannerProv, "fake", testTempDir(t), nil, 0, 2)
	pl.SetNonStreaming(func() bool { return true })
	pl.SetEngagementMode(func() string { return db.EngagementModeBounty })
	wk := agent.NewWorker(blockingWorkerProv, "fake", testTempDir(t), nil, 0, 2)
	wk.SetNonStreaming(func() bool { return true })
	wk.SetEngagementMode(func() string { return db.EngagementModeBounty })

	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return pl, wk })

	// Start evaluator loop with 25ms interval, then start both tasks.
	go e.CampaignEvaluator().Run(ctx)
	e.Run(ctx, task1)
	e.Run(ctx, task2)

	// Wait until worker on task1 has claimed intent1 and is in-flight.
	select {
	case <-workerStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for worker to start intent1")
	}
	// Ensure task2 also stamped first_run_at so it's active on the same campaign.
	_, _ = m.StampTaskFirstRun(task2.ID)
	// Make the 60s budget expiry deterministic instead of racing the wall clock:
	// advancing the evaluator clock well past the deadline makes the same stop
	// path run on the next 25ms tick. (60s leaves ample startup headroom under -race.)
	e.CampaignEvaluator().SetNowFunc(func() time.Time { return time.Now().Add(2 * time.Minute) })

	// Wait for BOTH tasks to be stopped by campaign_budget_time_exhausted well within 6s.
	waitUntil(t, 6*time.Second, "both campaign tasks stopped on shared time budget", func() bool {
		return m.TaskStatus(task1.ID) == "done" && m.TaskStatus(task2.ID) == "done" &&
			e.inflightCount(task1.ID) == 0 && e.inflightCount(task2.ID) == 0
	})

	// Verify DB state & CAS history for both tasks.
	for _, tk := range []*Task{task1, task2} {
		tid, _ := parseTaskID(tk.ID)
		st, err := m.pg.GetTaskCampaignState(tid)
		if err != nil {
			t.Fatalf("GetTaskCampaignState(%s): %v", tk.ID, err)
		}
		if st.StopReason != db.StopReasonCampaignBudgetTimeExhausted || st.StoppedAt == nil {
			t.Fatalf("task %s stop_reason=%q stopped_at=%v, want %s", tk.ID, st.StopReason, st.StoppedAt, db.StopReasonCampaignBudgetTimeExhausted)
		}
		stops, err := m.pg.ListTaskCampaignStops(tid)
		if err != nil || len(stops) != 1 || stops[0].StopReason != db.StopReasonCampaignBudgetTimeExhausted {
			t.Fatalf("task %s stops history=%+v err=%v", tk.ID, stops, err)
		}
	}

	// Verify in-flight worker was cancelled with AbortCampaignStopped ("campaign_stopped").
	if got, _ := workerCancelCode.Load().(string); got != "campaign_stopped" {
		t.Fatalf("worker cancel cause = %q, want campaign_stopped", got)
	}

	// Verify ZERO intents remain 'running' and intent1 is 'stopped'; intent2 was NOT claimed.
	n1, err := task1.Store.GetNode(intent1ID)
	if err != nil || n1 == nil || n1.State != "stopped" {
		t.Fatalf("intent1 state = %+v (err=%v), want stopped", n1, err)
	}
	n2, err := task1.Store.GetNode(intent2ID)
	if err != nil || n2 == nil || n2.State != "open" {
		t.Fatalf("intent2 should remain unclaimed (open) after stop, got %+v", n2)
	}
	var runningCount int
	if err := m.pg.QueryRow(`SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id = $1 AND kind = 'intent' AND state = 'running'`, task1.ExpID).Scan(&runningCount); err != nil {
		t.Fatal(err)
	}
	if runningCount != 0 {
		t.Fatalf("expected 0 running intents after stop, got %d", runningCount)
	}

	// Also add a brand-new open intent AFTER stop to confirm workers never claim new intents.
	intent3ID, err := task1.Store.AddIntent(map[string]any{"summary": "added after stop"}, 10, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	// Verify no new planner rounds or worker claims run after stop.
	callsAfterStop := plannerProv.callCount()
	task1.Notify()
	task2.Notify()
	time.Sleep(150 * time.Millisecond)
	if got := plannerProv.callCount(); got != callsAfterStop {
		t.Fatalf("planner executed after campaign stop: before=%d after=%d", callsAfterStop, got)
	}
	if n3, err := task1.Store.GetNode(intent3ID); err != nil || n3 == nil || n3.State != "open" {
		t.Fatalf("intent3 added after stop was claimed/mutated: %+v err=%v", n3, err)
	}

	// Verify logs contain task_id/campaign_id/mode/reason and NEVER leak policy exclusion content.
	logged := logBuf.String()
	if !strings.Contains(logged, fmt.Sprintf("campaign_id=%d", campID)) ||
		!strings.Contains(logged, "mode=bounty") ||
		!strings.Contains(logged, "reason=campaign_budget_time_exhausted") {
		t.Fatalf("stop logs missing required metadata:\n%s", logged)
	}
	if strings.Contains(logged, "TOP_SECRET_POLICY_EXCLUSION_TEXT_DO_NOT_LOG") {
		t.Fatalf("stop logs leaked policy content:\n%s", logged)
	}
}

func TestCampaignEvalTaskTimeOnlyStopsExpiredTask(t *testing.T) {
	m, err := NewManager(testTempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	campID := setupEvalCampaignFixture(t, m, db.Budget{
		TimeSeconds: 3600,
	}, nil)

	shortCap := int64(1)
	longCap := int64(3600)
	shortTask, err := m.CreateTaskWithOptions("short task", "goal", db.TaskCreateOptions{
		EngagementMode:     db.EngagementModeBounty,
		CampaignID:         &campID,
		TaskBudgetOverride: &db.TaskBudgetPatch{TimeSeconds: &shortCap},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(shortTask.ID, DeleteTaskOptions{}) })

	longTask, err := m.CreateTaskWithOptions("long task", "goal", db.TaskCreateOptions{
		EngagementMode:     db.EngagementModeBounty,
		CampaignID:         &campID,
		TaskBudgetOverride: &db.TaskBudgetPatch{TimeSeconds: &longCap},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(longTask.ID, DeleteTaskOptions{}) })

	e := NewEngine(m)
	e.SetCampaignEvalInterval(25 * time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	_, _ = m.StampTaskFirstRun(shortTask.ID)
	_, _ = m.StampTaskFirstRun(longTask.ID)

	// Record 50 egress tool_usage calls on longTask to ensure requests NEVER stop a task.
	longNum, _ := parseTaskID(longTask.ID)
	for i := 0; i < 50; i++ {
		_, _ = m.pg.Exec(`INSERT INTO tool_usage(tool_key, agent_key, task_id, exploration_id) VALUES ('Bash', 'worker', $1, $2)`, longNum, longTask.ExpID)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM tool_usage WHERE task_id = $1`, longNum) })

	go e.CampaignEvaluator().Run(ctx)

	waitUntil(t, 5*time.Second, "shortTask stops on budget_time_exhausted", func() bool {
		return m.TaskStatus(shortTask.ID) == "done"
	})

	shortNum, _ := parseTaskID(shortTask.ID)
	stShort, err := m.pg.GetTaskCampaignState(shortNum)
	if err != nil || stShort.StopReason != db.StopReasonBudgetTimeExhausted {
		t.Fatalf("shortTask state = %+v err=%v, want budget_time_exhausted", stShort, err)
	}
	// Sibling task MUST remain active and non-terminal!
	if isTerminalStatus(m.TaskStatus(longTask.ID)) {
		t.Fatalf("longTask must NOT stop when only shortTask hit its task time cap: status=%q", m.TaskStatus(longTask.ID))
	}
	stLong, _ := m.pg.GetTaskCampaignState(longNum)
	if stLong.StopReason != "" {
		t.Fatalf("longTask unexpectedly got stop_reason=%q", stLong.StopReason)
	}
}

func TestCampaignEvalTokensAndCostGuardTaskAndCampaignStops(t *testing.T) {
	m, err := NewManager(testTempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	pricing := db.BudgetPricing{
		InputUSDPerMillion:  1000.0, // $0.001 per token for deterministic small-number tests
		OutputUSDPerMillion: 1000.0,
	}

	// Sub-scenario A: Task token cap exhausts -> stops ONLY that task; sibling stays active.
	campID := setupEvalCampaignFixture(t, m, db.Budget{
		TimeSeconds: 3600,
		MaxTokens:   50000,
		MaxCostUSD:  100.0,
		Pricing:     pricing,
	}, nil)

	taskCap := int64(300)
	taskA, err := m.CreateTaskWithOptions("tok cap task A", "goal", db.TaskCreateOptions{
		EngagementMode:     db.EngagementModeBounty,
		CampaignID:         &campID,
		TaskBudgetOverride: &db.TaskBudgetPatch{MaxTokens: &taskCap},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(taskA.ID, DeleteTaskOptions{}) })

	taskB, err := m.CreateTaskWithOptions("tok cap task B", "goal", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeBounty,
		CampaignID:     &campID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(taskB.ID, DeleteTaskOptions{}) })

	_, _ = m.StampTaskFirstRun(taskA.ID)
	_, _ = m.StampTaskFirstRun(taskB.ID)

	e := NewEngine(m)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		e.CampaignEvaluator().Wait()
	})

	taskANum, _ := parseTaskID(taskA.ID)
	fakeProv := &scriptedProvider{
		step: func(_ int, _ llm.CompletionRequest) []llm.StreamEvent {
			return []llm.StreamEvent{
				{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 200}},
				{Type: llm.SETextDelta, Text: "ok"},
				{Type: llm.SEMessageDelta, StopReason: "end_turn", Usage: llm.Usage{OutputTokens: 150}},
			}
		},
	}
	guardedA := agent.WithBudgetGuard(fakeProv, agent.BudgetGuardConfig{
		TaskID:           taskANum,
		AgentName:        "worker",
		Store:            m.pg,
		DefaultMaxTokens: func() int { return 100 },
		OnBudgetExhausted: func(_ context.Context, be *db.ErrBudgetExceeded) {
			e.CampaignEvaluator().HandleBudgetExceeded(be)
		},
	})

	// Request with small prompt + MaxTokens=50 fits in 300 cap, then settles 350 actual tokens -> exceeds 300!
	_, _, _, err = guardedA.Complete(ctx, llm.CompletionRequest{
		Messages:  []llm.Message{llm.UserText("hi")},
		MaxTokens: 50,
	})
	if err != nil {
		t.Fatalf("first guarded call should succeed and settle: %v", err)
	}

	waitUntil(t, 5*time.Second, "taskA stops on budget_tokens_exhausted", func() bool {
		return m.TaskStatus(taskA.ID) == "done"
	})
	if stA, _ := m.pg.GetTaskCampaignState(taskANum); stA == nil || stA.StopReason != db.StopReasonBudgetTokensExhausted {
		t.Fatalf("taskA state = %+v, want budget_tokens_exhausted", stA)
	}
	if isTerminalStatus(m.TaskStatus(taskB.ID)) {
		t.Fatalf("taskB must stay active when taskA hit task cap")
	}

	// Sub-scenario B: Campaign cost pool exhausted -> stops ALL active bounty tasks in campaign!
	campCostID := setupEvalCampaignFixture(t, m, db.Budget{
		TimeSeconds: 3600,
		MaxCostUSD:  0.50, // $0.50 at $1000/1M = 500 tokens total across campaign
		Pricing:     pricing,
	}, nil)
	cTask1, err := m.CreateTaskWithOptions("camp cost 1", "goal", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeBounty,
		CampaignID:     &campCostID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(cTask1.ID, DeleteTaskOptions{}) })
	cTask2, err := m.CreateTaskWithOptions("camp cost 2", "goal", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeBounty,
		CampaignID:     &campCostID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(cTask2.ID, DeleteTaskOptions{}) })

	_, _ = m.StampTaskFirstRun(cTask1.ID)
	_, _ = m.StampTaskFirstRun(cTask2.ID)

	cTask1Num, _ := parseTaskID(cTask1.ID)
	cTask2Num, _ := parseTaskID(cTask2.ID)
	guardedC1 := agent.WithBudgetGuard(fakeProv, agent.BudgetGuardConfig{
		TaskID:           cTask1Num,
		AgentName:        "worker",
		Store:            m.pg,
		DefaultMaxTokens: func() int { return 600 },
		OnBudgetExhausted: func(_ context.Context, be *db.ErrBudgetExceeded) {
			e.CampaignEvaluator().HandleBudgetExceeded(be)
		},
	})
	// Request requires ~650 tokens -> $0.65 > $0.50 campaign cost pool -> denied BEFORE calling provider!
	callsBefore := fakeProv.callCount()
	_, _, _, err = guardedC1.Complete(ctx, llm.CompletionRequest{
		Messages:  []llm.Message{llm.UserText("exceed campaign cost")},
		MaxTokens: 600,
	})
	var be *db.ErrBudgetExceeded
	if !errors.As(err, &be) || be.Scope != db.BudgetScopeCampaign || be.Reason != db.StopReasonCampaignBudgetCostExhausted {
		t.Fatalf("expected campaign cost ErrBudgetExceeded, got %v", err)
	}
	if fakeProv.callCount() != callsBefore {
		t.Fatal("denied reservation must NOT invoke underlying provider")
	}

	// BOTH cTask1 and cTask2 must stop with campaign_budget_cost_exhausted!
	waitUntil(t, 5*time.Second, "both campaign tasks stopped on campaign_budget_cost_exhausted", func() bool {
		return m.TaskStatus(cTask1.ID) == "done" && m.TaskStatus(cTask2.ID) == "done"
	})
	for _, tid := range []int64{cTask1Num, cTask2Num} {
		st, err := m.pg.GetTaskCampaignState(tid)
		if err != nil || st.StopReason != db.StopReasonCampaignBudgetCostExhausted {
			t.Fatalf("task %d state = %+v err=%v, want %s", tid, st, err, db.StopReasonCampaignBudgetCostExhausted)
		}
	}
}

func TestLegacyTimeoutWinsTieOverBudgetTime(t *testing.T) {
	m, err := NewManager(testTempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	prevResolve := agent.ToolResolve
	prevAugment := agent.ToolAugment
	t.Cleanup(func() {
		agent.ToolResolve = prevResolve
		agent.ToolAugment = prevAugment
	})
	agent.ToolResolve = nil
	agent.ToolAugment = nil

	// Both legacy timeout_seconds AND campaign/task time_seconds = 1s (exact tie!).
	campID := setupEvalCampaignFixture(t, m, db.Budget{
		TimeSeconds: 1,
	}, &db.TaskBudget{
		TimeSeconds: 1,
	})
	task, err := m.CreateTaskWithOptions("bounty tie timeout", "goal", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeBounty,
		CampaignID:     &campID,
		TimeoutSeconds: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	e := NewEngine(m)
	e.SetCampaignEvalInterval(25 * time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		e.StopTask(task.ID)
	})

	pl := agent.NewPlanner(&scriptedProvider{}, "fake", testTempDir(t), nil, 0, 2)
	pl.SetNonStreaming(func() bool { return true })
	pl.SetEngagementMode(func() string { return db.EngagementModeBounty })
	wk := agent.NewWorker(&scriptedProvider{}, "fake", testTempDir(t), nil, 0, 2)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return pl, wk })

	// Stamp first_run_at so deadline_at == first_run_at + 1s == clock_started_at + 1s (exact tie!).
	_, _ = m.StampTaskFirstRun(task.ID)
	// Evaluate with a clock strictly past the tied deadline.
	e.CampaignEvaluator().SetNowFunc(func() time.Time { return time.Now().Add(5 * time.Second) })
	e.CampaignEvaluator().EvaluateOnce(ctx)

	waitUntil(t, 5*time.Second, "legacy timeout wins tie and persists status=timeout", func() bool {
		return m.TaskStatus(task.ID) == "timeout"
	})

	tid, _ := parseTaskID(task.ID)
	pt, err := m.pg.GetTask(tid)
	if err != nil || pt == nil || pt.Status != "timeout" {
		t.Fatalf("persisted task = %+v err=%v, want status=timeout", pt, err)
	}
	st, err := m.pg.GetTaskCampaignState(tid)
	if err != nil || st.StopReason != "" {
		t.Fatalf("tie winner must be legacy timeout without campaign stop_reason, got %+v err=%v", st, err)
	}
}

func TestPauseSuspendsEvalAndResumeStopsImmediatelyIfExpired(t *testing.T) {
	m, err := NewManager(testTempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, testTempDir(t), testTempDir(t), testTempDir(t))
	t.Cleanup(func() {
		cancel()
		s.CampaignEvaluator().Wait()
		for _, tk := range m.List() {
			s.engine.StopTask(tk.ID)
		}
	})
	s.SetCampaignEvalInterval(25 * time.Millisecond)

	campID := setupEvalCampaignFixture(t, m, db.Budget{
		TimeSeconds: 3600,
	}, nil)
	cap1s := int64(1)
	task, err := m.CreateTaskWithOptions("pause resume bounty", "goal", db.TaskCreateOptions{
		EngagementMode:     db.EngagementModeBounty,
		CampaignID:         &campID,
		TaskBudgetOverride: &db.TaskBudgetPatch{TimeSeconds: &cap1s},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.engine.StopTask(task.ID)
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
	})

	// Stamp first_run_at, then pause BEFORE expiration.
	_, _ = m.StampTaskFirstRun(task.ID)
	res, err := s.applyTaskControl(task, "pause")
	if err != nil || !res.Paused {
		t.Fatalf("pause failed: res=%+v err=%v", res, err)
	}

	// Advance clock well past the 1s task budget while paused and run evaluator passes.
	s.CampaignEvaluator().SetNowFunc(func() time.Time { return time.Now().Add(10 * time.Second) })
	s.CampaignEvaluator().EvaluateOnce(ctx)
	time.Sleep(100 * time.Millisecond)

	// MUST NOT stop while paused!
	if isTerminalStatus(m.TaskStatus(task.ID)) {
		t.Fatalf("paused task must NOT be stopped while paused, got status=%q", m.TaskStatus(task.ID))
	}
	tid, _ := parseTaskID(task.ID)
	if st, _ := m.pg.GetTaskCampaignState(tid); st.StopReason != "" {
		t.Fatalf("paused task must keep empty stop_reason while paused, got %q", st.StopReason)
	}

	// Resume task -> immediately re-evaluated and stopped with budget_time_exhausted!
	resumeRes, err := s.applyTaskControl(task, "resume")
	if err != nil {
		t.Fatalf("resume failed: %v", err)
	}
	if resumeRes.Status != "done" || m.TaskStatus(task.ID) != "done" {
		t.Fatalf("expected immediate stop on resume of expired task: res=%+v status=%q", resumeRes, m.TaskStatus(task.ID))
	}
	st, err := m.pg.GetTaskCampaignState(tid)
	if err != nil || st.StopReason != db.StopReasonBudgetTimeExhausted {
		t.Fatalf("expected budget_time_exhausted on resume, got %+v err=%v", st, err)
	}
}

func TestBootRecoveryExpiresStaleReservationsNormalizesIntentsAndDoesNotReviveDone(t *testing.T) {
	m1, err := NewManager(testTempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m1.Close()

	campID := setupEvalCampaignFixture(t, m1, db.Budget{
		TimeSeconds: 3600,
		MaxTokens:   10000,
		MaxCostUSD:  1.0,
		Pricing:     db.BudgetPricing{InputUSDPerMillion: 10.0},
	}, nil)

	// 1. Already-stopped (done) bounty task with a leftover 'running' intent (simulating crash mid-stop).
	doneTask, err := m1.CreateTaskWithOptions("boot done task", "goal", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeBounty,
		CampaignID:     &campID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m1.DeleteTask(doneTask.ID, DeleteTaskOptions{}) })
	doneNum, _ := parseTaskID(doneTask.ID)
	_, _ = m1.StampTaskFirstRun(doneTask.ID)
	doneIntentID, err := doneTask.Store.AddIntent(map[string]any{"summary": "leftover running intent"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := doneTask.Store.ClaimIntent(doneIntentID, "work#1"); err != nil || !ok {
		t.Fatalf("ClaimIntent: ok=%v err=%v", ok, err)
	}
	if won, _, _, err := m1.pg.StopTaskCampaign(context.Background(), doneNum, db.StopReasonBudgetTokensExhausted, nil); err != nil || !won {
		t.Fatalf("StopTaskCampaign: won=%v err=%v", won, err)
	}

	// 2. Active bounty task whose task time expired while server was down + stale orphaned reservation.
	cap1s := int64(1)
	expiredTask, err := m1.CreateTaskWithOptions("boot expired task", "goal", db.TaskCreateOptions{
		EngagementMode:     db.EngagementModeBounty,
		CampaignID:         &campID,
		TaskBudgetOverride: &db.TaskBudgetPatch{TimeSeconds: &cap1s},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m1.DeleteTask(expiredTask.ID, DeleteTaskOptions{}) })
	expNum, _ := parseTaskID(expiredTask.ID)
	_, _ = m1.StampTaskFirstRun(expiredTask.ID)
	// Backdate first_run_at so it's already expired on boot.
	if _, err := m1.pg.Exec(`UPDATE tasks SET first_run_at = now() - interval '10 minutes' WHERE id = $1`, expNum); err != nil {
		t.Fatal(err)
	}
	// Create an orphaned reservation and backdate it by 2 hours.
	orphanRes, err := m1.pg.ReserveLLMBudget(context.Background(), expNum, "worker", 500, 0.05)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m1.pg.Exec(`UPDATE llm_budget_reservations SET created_at = now() - interval '2 hours' WHERE id = $1`, orphanRes.ID); err != nil {
		t.Fatal(err)
	}

	// 3. Paused bounty task (already expired clock) must stay paused on boot.
	pausedTask, err := m1.CreateTaskWithOptions("boot paused task", "goal", db.TaskCreateOptions{
		EngagementMode:     db.EngagementModeBounty,
		CampaignID:         &campID,
		TaskBudgetOverride: &db.TaskBudgetPatch{TimeSeconds: &cap1s},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m1.DeleteTask(pausedTask.ID, DeleteTaskOptions{}) })
	pausedNum, _ := parseTaskID(pausedTask.ID)
	_, _ = m1.StampTaskFirstRun(pausedTask.ID)
	if _, err := m1.pg.Exec(`UPDATE tasks SET first_run_at = now() - interval '10 minutes', paused = true WHERE id = $1`, pausedNum); err != nil {
		t.Fatal(err)
	}

	// Simulate fresh process boot with a brand-new Manager + Server!
	m2, err := NewManager(testTempDir(t), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m2.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	s2 := New(ctx, m2, testTempDir(t), testTempDir(t), testTempDir(t))
	t.Cleanup(func() {
		cancel()
		s2.CampaignEvaluator().Wait()
		for _, tk := range m2.List() {
			s2.engine.StopTask(tk.ID)
		}
	})

	// Check 1: Stale orphaned reservation was released on boot (campaign reserved back to 0).
	campSnap, err := m2.pg.BudgetUsageForCampaign(ctx, campID)
	if err != nil {
		t.Fatal(err)
	}
	if campSnap.TokensReserved != 0 || campSnap.CostReserved != 0 {
		t.Fatalf("boot recovery did not release stale reservation: %+v", campSnap)
	}

	// Check 2: doneTask did NOT revive, and its leftover 'running' intent became 'stopped' (NOT 'open'!).
	if st := m2.TaskStatus(doneTask.ID); st != "done" {
		t.Fatalf("doneTask revived on boot: status=%q", st)
	}
	if s2.engine.Started(doneTask.ID) {
		t.Fatal("doneTask engine loops must NOT start on boot")
	}
	reloadedDoneIntent, err := doneTask.Store.GetNode(doneIntentID)
	if err != nil || reloadedDoneIntent == nil || reloadedDoneIntent.State != "stopped" {
		t.Fatalf("doneTask leftover running intent = %+v (err=%v), want stopped", reloadedDoneIntent, err)
	}

	// Check 3: expiredTask was stopped on boot BEFORE running loops.
	if st := m2.TaskStatus(expiredTask.ID); st != "done" {
		t.Fatalf("expiredTask status after boot = %q, want done", st)
	}
	if expState, _ := m2.pg.GetTaskCampaignState(expNum); expState == nil || expState.StopReason != db.StopReasonBudgetTimeExhausted {
		t.Fatalf("expiredTask stop_reason = %+v, want budget_time_exhausted", expState)
	}
	if s2.engine.Started(expiredTask.ID) {
		t.Fatal("expiredTask must not start engine loops after boot stop")
	}

	// Check 4: pausedTask stays paused on boot (not stopped while paused).
	if isTerminalStatus(m2.TaskStatus(pausedTask.ID)) || !s2.engine.IsPaused(pausedTask.ID) {
		t.Fatalf("pausedTask should remain paused on boot: status=%q enginePaused=%v", m2.TaskStatus(pausedTask.ID), s2.engine.IsPaused(pausedTask.ID))
	}
}

func TestTaskLLMRuntimeWrapsBountyOnlyNotPentestOrRedteam(t *testing.T) {
	m, err := NewManager(testTempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, testTempDir(t), testTempDir(t), testTempDir(t))
	t.Cleanup(func() {
		cancel()
		s.CampaignEvaluator().Wait()
		for _, tk := range m.List() {
			s.engine.StopTask(tk.ID)
		}
	})

	// Install a fake global provider so taskLLMRuntime.current() resolves cleanly.
	baseProv := &scriptedProvider{}
	s.cfgMu.Lock()
	s.llmProv = baseProv
	s.llmCfg = agent.Config{Model: "fake", MaxTokens: 1024}
	s.llmOn = true
	s.cfgMu.Unlock()

	campID := setupEvalCampaignFixture(t, m, db.Budget{TimeSeconds: 3600, MaxTokens: 500_000}, nil)

	bountyTask, err := m.CreateTaskWithOptions("wrap bounty", "goal", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeBounty,
		CampaignID:     &campID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(bountyTask.ID, DeleteTaskOptions{}) })

	pentestTask, err := m.CreateTask("wrap pentest", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(pentestTask.ID, DeleteTaskOptions{}) })

	redteamTask, err := m.CreateTaskWithOptions("wrap redteam", "goal", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeRedteam,
		CampaignID:     &campID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(redteamTask.ID, DeleteTaskOptions{}) })

	// Bounty task: goals, planner, worker, mainagent ALL resolve to *agent.BudgetGuardProvider.
	bBundle := s.agentsForTask(bountyTask)
	for name, rt := range map[string]*taskLLMRuntime{
		"goals":     bBundle.runtime,
		"planner":   bBundle.plannerRuntime,
		"worker":    bBundle.workerRuntime,
		"mainagent": bBundle.mainRuntime,
	} {
		sel, err := rt.current()
		if err != nil {
			t.Fatalf("bounty %s current(): %v", name, err)
		}
		if _, ok := sel.provider.(*agent.BudgetGuardProvider); !ok {
			t.Fatalf("bounty %s provider type=%T, want *agent.BudgetGuardProvider", name, sel.provider)
		}
	}

	// Pentest & redteam tasks: receive original unwrapped provider directly (zero overhead).
	for label, tk := range map[string]*Task{"pentest": pentestTask, "redteam": redteamTask} {
		bundle := s.agentsForTask(tk)
		sel, err := bundle.workerRuntime.current()
		if err != nil {
			t.Fatalf("%s current(): %v", label, err)
		}
		if _, isGuard := sel.provider.(*agent.BudgetGuardProvider); isGuard {
			t.Fatalf("%s task must NOT wrap provider with BudgetGuardProvider", label)
		}
	}

	// Verify budget exceeded errors are NEVER treated as retryable stream errors or quota failover errors.
	be := &db.ErrBudgetExceeded{Scope: db.BudgetScopeCampaign, Reason: db.StopReasonCampaignBudgetTokensExhausted}
	if isRetryableStreamError(be) {
		t.Fatal("ErrBudgetExceeded must not be retried by taskLLMRuntime")
	}
	if isQuotaExhaustedError(be) {
		t.Fatal("ErrBudgetExceeded must not trigger LLM profile quota failover")
	}

	// Verify triggered reporter run on a bounty task also enforces the budget guard
	// (consumes campaign tokens and respects caps without bypassing).
	reporterProv := &scriptedProvider{
		step: func(_ int, _ llm.CompletionRequest) []llm.StreamEvent {
			return []llm.StreamEvent{
				{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 90}},
				{Type: llm.SETextDelta, Text: "report complete"},
				{Type: llm.SEMessageDelta, StopReason: "end_turn", Usage: llm.Usage{OutputTokens: 35}},
			}
		},
	}
	ca := agent.NewChatAgent(reporterProv, "fake", testTempDir(t), nil, 0)
	ca.SetNonStreaming(func() bool { return true })
	s.cfgMu.Lock()
	s.chatAgent = ca
	s.llmCfg = agent.Config{Model: "fake", MaxTokens: 512}
	s.cfgMu.Unlock()

	bountyNum, _ := parseTaskID(bountyTask.ID)
	conv, err := m.pg.CreateConversation("reporter", "bounty report", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteConversation(conv.ID) })
	s.runConversationSyncForTask(conv, "summarize finding", s.convBusyKey(conv.ID), bountyNum)

	bSnap, err := m.pg.BudgetUsageForTask(ctx, bountyNum)
	if err != nil {
		t.Fatal(err)
	}
	if bSnap.TokensConsumed != 125 || bSnap.TokensReserved != 0 || reporterProv.callCount() != 1 {
		acts, _, _ := m.pg.ConvActivityList(conv.ID, 0, 50)
		t.Fatalf("triggered reporter on bounty task did not settle budget counters: snap=%+v calls=%d acts=%+v", bSnap, reporterProv.callCount(), acts)
	}

	// Verify a triggered reporter run on a tiny-budget bounty task is denied
	// BEFORE calling the provider and triggers task/campaign stop.
	tinyCampID := setupEvalCampaignFixture(t, m, db.Budget{TimeSeconds: 3600, MaxTokens: 10}, nil)
	tinyTask, err := m.CreateTaskWithOptions("tiny reporter bounty", "goal", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeBounty,
		CampaignID:     &tinyCampID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(tinyTask.ID, DeleteTaskOptions{}) })
	tinyNum, _ := parseTaskID(tinyTask.ID)
	convDenied, err := m.pg.CreateConversation("reporter", "bounty report denied", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteConversation(convDenied.ID) })
	callsBeforeDenied := reporterProv.callCount()
	s.runConversationSyncForTask(convDenied, "summarize finding", s.convBusyKey(convDenied.ID), tinyNum)
	if reporterProv.callCount() != callsBeforeDenied {
		t.Fatalf("denied bounty reporter should not invoke provider: before=%d after=%d", callsBeforeDenied, reporterProv.callCount())
	}
	waitUntil(t, 5*time.Second, "tinyTask stopped after denied reporter budget reservation", func() bool {
		return m.TaskStatus(tinyTask.ID) == "done"
	})
}

func TestCampaignEvalConcurrentBudgetExhaustionAndStopCASRace(t *testing.T) {
	m, err := NewManager(testTempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	pricing := db.BudgetPricing{InputUSDPerMillion: 100.0, OutputUSDPerMillion: 100.0}
	campID := setupEvalCampaignFixture(t, m, db.Budget{
		TimeSeconds: 3600,
		MaxTokens:   1000,
		Pricing:     pricing,
	}, nil)

	task1, err := m.CreateTaskWithOptions("race task 1", "goal", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeBounty,
		CampaignID:     &campID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task1.ID, DeleteTaskOptions{}) })

	task2, err := m.CreateTaskWithOptions("race task 2", "goal", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeBounty,
		CampaignID:     &campID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task2.ID, DeleteTaskOptions{}) })

	_, _ = m.StampTaskFirstRun(task1.ID)
	_, _ = m.StampTaskFirstRun(task2.ID)
	t1Num, _ := parseTaskID(task1.ID)
	t2Num, _ := parseTaskID(task2.ID)

	e := NewEngine(m)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		e.CampaignEvaluator().Wait()
	})

	fakeProv := &scriptedProvider{
		step: func(_ int, _ llm.CompletionRequest) []llm.StreamEvent {
			return []llm.StreamEvent{
				{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 120}},
				{Type: llm.SETextDelta, Text: "ok"},
				{Type: llm.SEMessageDelta, StopReason: "end_turn", Usage: llm.Usage{OutputTokens: 80}},
			}
		},
	}

	makeGuard := func(tid int64) llm.Provider {
		return agent.WithBudgetGuard(fakeProv, agent.BudgetGuardConfig{
			TaskID:           tid,
			AgentName:        "worker",
			Store:            m.pg,
			DefaultMaxTokens: func() int { return 100 },
			OnBudgetExhausted: func(_ context.Context, be *db.ErrBudgetExceeded) {
				e.CampaignEvaluator().HandleBudgetExceeded(be)
			},
		})
	}
	g1 := makeGuard(t1Num)
	g2 := makeGuard(t2Num)

	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 16; i++ {
		wg.Add(1)
		prov := g1
		if i%2 == 1 {
			prov = g2
		}
		go func(p llm.Provider) {
			defer wg.Done()
			<-start
			for j := 0; j < 3; j++ {
				_, _, _, callErr := p.Complete(ctx, llm.CompletionRequest{
					Messages:  []llm.Message{llm.UserText("probe")},
					MaxTokens: 100,
				})
				if callErr != nil {
					if db.IsBudgetExceeded(callErr) || errors.Is(callErr, db.ErrConflict) || ctx.Err() != nil {
						return
					}
					t.Errorf("unexpected error in concurrent guarded call: %v", callErr)
					return
				}
			}
		}(prov)
	}
	// Concurrent evaluator ticks racing with guard callbacks.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 5; j++ {
				e.CampaignEvaluator().EvaluateOnce(ctx)
				time.Sleep(5 * time.Millisecond)
			}
		}()
	}
	close(start)
	wg.Wait()

	waitUntil(t, 5*time.Second, "both race tasks stopped", func() bool {
		return m.TaskStatus(task1.ID) == "done" && m.TaskStatus(task2.ID) == "done"
	})

	// Campaign counters must be non-negative, zero reserved left behind, and each task has exactly 1 CAS stop record.
	snap, err := m.pg.BudgetUsageForCampaign(ctx, campID)
	if err != nil {
		t.Fatal(err)
	}
	if snap.TokensReserved != 0 || snap.CostReserved != 0 || snap.TokensConsumed < 0 || snap.CostConsumed < 0 {
		t.Fatalf("corrupted campaign counters after race: %+v", snap)
	}
	for _, tid := range []int64{t1Num, t2Num} {
		stops, err := m.pg.ListTaskCampaignStops(tid)
		if err != nil || len(stops) != 1 {
			t.Fatalf("task %d expected exactly 1 CAS stop record, got %+v err=%v", tid, stops, err)
		}
		st, _ := m.pg.GetTaskCampaignState(tid)
		if st.StopReason != db.StopReasonCampaignBudgetTokensExhausted {
			t.Fatalf("task %d stop_reason=%q, want %s", tid, st.StopReason, db.StopReasonCampaignBudgetTokensExhausted)
		}
	}
}

// blockingCancelProvider blocks in Complete/Stream until ctx is cancelled,
// reporting start and cancellation cause to test controlled drain/cancellation.
type blockingCancelProvider struct {
	mu       sync.Mutex
	onStart  func()
	onCancel func(context.Context)
}

func (p *blockingCancelProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if p.onStart != nil {
		p.onStart()
	}
	<-ctx.Done()
	if p.onCancel != nil {
		p.onCancel(ctx)
	}
	return llm.Message{}, "", llm.Usage{}, ctx.Err()
}

func (p *blockingCancelProvider) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if p.onStart != nil {
			p.onStart()
		}
		<-ctx.Done()
		if p.onCancel != nil {
			p.onCancel(ctx)
		}
		yield(llm.StreamEvent{}, ctx.Err())
	}
}

// lockedLogBuffer is a race-safe log writer for tests that read captured output.
type lockedLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
