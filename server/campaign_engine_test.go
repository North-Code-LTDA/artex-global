package server

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// scriptedProvider is a deterministic fake llm.Provider for engine integration
// tests. Each Complete/Stream call invokes step(callIndex, req) and yields its
// events, recording observed tool names and requests.
type scriptedProvider struct {
	mu          sync.Mutex
	calls       int
	toolNames   [][]string
	requests    []llm.CompletionRequest
	step        func(call int, req llm.CompletionRequest) []llm.StreamEvent
	onCallStart func(call int, req llm.CompletionRequest)
}

func (p *scriptedProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.mu.Lock()
	p.calls++
	call := p.calls
	names := make([]string, 0, len(req.Tools))
	for _, td := range req.Tools {
		names = append(names, td.Name)
	}
	p.toolNames = append(p.toolNames, names)
	p.requests = append(p.requests, req)
	startHook := p.onCallStart
	stepFn := p.step
	p.mu.Unlock()

	if startHook != nil {
		startHook(call, req)
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		if ctx.Err() != nil {
			yield(llm.StreamEvent{}, ctx.Err())
			return
		}
		var events []llm.StreamEvent
		if stepFn != nil {
			events = stepFn(call, req)
		} else {
			events = textEndTurnEvents("done")
		}
		for _, ev := range events {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (p *scriptedProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func (p *scriptedProvider) callCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func (p *scriptedProvider) allToolNames() [][]string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([][]string, len(p.toolNames))
	for i, s := range p.toolNames {
		out[i] = append([]string(nil), s...)
	}
	return out
}

func textEndTurnEvents(text string) []llm.StreamEvent {
	return []llm.StreamEvent{
		{Type: llm.SETextDelta, Text: text},
		{Type: llm.SEMessageDelta, StopReason: "end_turn"},
	}
}

func toolUseEvents(id, name string, input map[string]any) []llm.StreamEvent {
	raw, _ := json.Marshal(input)
	return []llm.StreamEvent{
		{Type: llm.SEToolUseStart, ToolID: id, ToolName: name},
		{Type: llm.SEToolInputJSON, Text: string(raw)},
		{Type: llm.SEMessageDelta, StopReason: "tool_use"},
	}
}

// setupCampaignTestFixture creates a Company -> Program -> Policy -> Campaign
// chain in PostgreSQL and registers cleanups.
func setupCampaignTestFixture(t *testing.T, m *Manager) (campaignID int64) {
	t.Helper()
	suffix := time.Now().UnixNano()
	coID, _, err := m.pg.Companies().UpsertCompany(fmt.Sprintf("T7 Eng Co %d", suffix), "")
	if err != nil {
		t.Fatalf("UpsertCompany: %v", err)
	}
	t.Cleanup(func() { _, _ = m.pg.Companies().DeleteCompanyWithAssets(coID, true) })

	prog, err := m.pg.CreateProgram(db.ProgramCreateInput{
		CompanyID: coID,
		Name:      fmt.Sprintf("T7 Eng Prog %d", suffix),
	})
	if err != nil {
		t.Fatalf("CreateProgram: %v", err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProgram(prog.ID) })

	pol, err := m.pg.CreatePolicy(prog.ID, db.PolicyInput{
		Name: "T7 Eng Policy",
		Exclusions: []db.PolicyExclusion{
			{Type: "subdomain", Value: "oos.eng.example.com"},
		},
	})
	if err != nil {
		t.Fatalf("CreatePolicy: %v", err)
	}
	t.Cleanup(func() { _ = m.pg.DeletePolicy(pol.ID) })

	camp, err := m.pg.CreateCampaign(db.CampaignCreateInput{
		ProgramID: prog.ID,
		PolicyID:  pol.ID,
		Name:      fmt.Sprintf("T7 Eng Camp %d", suffix),
		Budget: db.Budget{
			TimeSeconds: 3600,
			MaxTokens:   100000,
		},
		DefaultStagnation: &db.Stagnation{
			Enabled:       true,
			WindowSeconds: 600,
		},
	})
	if err != nil {
		t.Fatalf("CreateCampaign: %v", err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteCampaign(camp.ID) })
	return camp.ID
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for: %s", timeout, desc)
}

func TestBountyContinuousEngineGoalProvenDoesNotFinishOrCancelWorker(t *testing.T) {
	m, err := NewManager(testTempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	// Ensure agent global hooks don't interfere; explicitly inject goal_met via
	// ToolResolve to verify bounty planner strips it anyway.
	prevResolve := agent.ToolResolve
	prevAugment := agent.ToolAugment
	t.Cleanup(func() {
		agent.ToolResolve = prevResolve
		agent.ToolAugment = prevAugment
	})
	agent.ToolAugment = nil
	agent.ToolResolve = func(_ context.Context, _ string, tools []actool.CoreTool) []actool.CoreTool {
		return append(tools, agent.NewToolSet(nil, "").GoalMetTool())
	}

	campID := setupCampaignTestFixture(t, m)
	task, err := m.CreateTaskWithOptions("bounty continuous", "find high value vulns", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeBounty,
		CampaignID:     &campID,
		TimeoutSeconds: 0, // no legacy timeout — first_run_at must still be stamped!
	})
	if err != nil {
		t.Fatalf("CreateTask bounty: %v", err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	// Create a single open goal and an evidence fact so prove_goal proves the LAST goal.
	goalID, err := task.Store.AddGoal(map[string]any{"text": "initial milestone"}, "system")
	if err != nil {
		t.Fatalf("AddGoal: %v", err)
	}
	factID, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "verified evidence"}, 5, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatalf("AddNode fact: %v", err)
	}

	// Simulate an active running worker under the task exec context.
	e := NewEngine(m)
	e.debounce = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		e.StopTask(task.ID)
	})

	workerExecCtx := e.execContextFor(ctx, task.ID)

	round1Done := make(chan struct{}, 1)
	round2Done := make(chan struct{}, 1)
	var plannerRounds atomic.Int32
	pProv := &scriptedProvider{
		step: func(call int, req llm.CompletionRequest) []llm.StreamEvent {
			switch call {
			case 1:
				// Round 1, turn 1: prove the ONLY open goal!
				return toolUseEvents("tu_prove_1", "prove_goal", map[string]any{
					"goal_id":     goalID,
					"evidence_id": factID,
					"reason":      "milestone proven",
				})
			case 2:
				// Round 1, turn 2: finish round 1.
				select {
				case round1Done <- struct{}{}:
				default:
				}
				plannerRounds.Add(1)
				return textEndTurnEvents("round 1 complete")
			default:
				// Round 2 (triggered when ZERO open goals and ZERO active intents exist!):
				select {
				case round2Done <- struct{}{}:
				default:
				}
				plannerRounds.Add(1)
				return textEndTurnEvents("round 2 complete")
			}
		},
	}

	pl := agent.NewPlanner(pProv, "fake-model", testTempDir(t), nil, 0, 4)
	pl.SetNonStreaming(func() bool { return true })
	pl.SetEngagementMode(func() string { return task.lifecycleSnapshot().EngagementMode })
	pl.SetCampaignContext(func(context.Context) string {
		tid, _ := parseTaskID(task.ID)
		return buildPlannerCampaignContextForTask(m.pg, tid)
	})
	wk := agent.NewWorker(&scriptedProvider{}, "fake-model", testTempDir(t), nil, 0, 2)
	wk.SetNonStreaming(func() bool { return true })
	wk.SetEngagementMode(func() string { return task.lifecycleSnapshot().EngagementMode })

	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return pl, wk })
	e.Run(ctx, task)

	// Wait for round 1 (which calls prove_goal on the only open goal).
	select {
	case <-round1Done:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for bounty planner round 1")
	}

	// Give plannerLoop a moment to finish post-Plan handling.
	waitUntil(t, 5*time.Second, "goal marked met and round 1 settled", func() bool {
		n, err := task.Store.GetNode(goalID)
		return err == nil && n != nil && n.State == "met" && e.inflightCount(task.ID) == 0
	})

	// 1. Task MUST stay non-terminal (NOT done) even though ALL goals are met!
	if st := m.TaskStatus(task.ID); isTerminalStatus(st) {
		t.Fatalf("bounty task wrongly terminated after last goal met: status=%q", st)
	}
	taskNum, _ := parseTaskID(task.ID)
	pt, err := m.pg.GetTask(taskNum)
	if err != nil || pt == nil {
		t.Fatalf("GetTask: %v", err)
	}
	if isTerminalStatus(pt.Status) {
		t.Fatalf("persisted bounty task status=%q, want non-terminal", pt.Status)
	}

	// 2. first_run_at MUST be stamped for bounty even when TimeoutSeconds == 0!
	if pt.FirstRunAt == nil {
		t.Fatal("first_run_at was NOT stamped for bounty task with TimeoutSeconds=0")
	}
	if pt.DeadlineAt != nil {
		t.Fatalf("bounty task with TimeoutSeconds=0 should keep legacy deadline_at=nil, got %v", pt.DeadlineAt)
	}

	// 3. Running worker exec context MUST NOT have been cancelled (no AbortGoalMet).
	if workerExecCtx.Err() != nil {
		t.Fatalf("bounty prove_goal cancelled running worker context: %v (cause=%v)", workerExecCtx.Err(), context.Cause(workerExecCtx))
	}

	// 4. goal_met MUST be absent from the tools offered to the bounty planner,
	//    and the campaign context block was delivered in the round input (not system).
	for i, tools := range pProv.allToolNames() {
		for _, name := range tools {
			if name == "goal_met" {
				t.Fatalf("bounty planner call #%d was offered goal_met: %v", i+1, tools)
			}
		}
	}
	pProv.mu.Lock()
	firstReq := pProv.requests[0]
	pProv.mu.Unlock()
	if strings.Contains(strings.Join(firstReq.System, "\n"), "[CONTEXTO DE CAMPANHA") {
		t.Fatal("bounty planner system prompt must not contain campaign context")
	}
	var firstUser strings.Builder
	for _, msg := range firstReq.Messages {
		if msg.Role == llm.RoleUser {
			firstUser.WriteString(msg.Text())
		}
	}
	if !strings.Contains(firstUser.String(), "[CONTEXTO DE CAMPANHA — PLANNER BUG BOUNTY]") {
		t.Fatalf("bounty planner round 1 user input missing campaign context:\n%s", firstUser.String())
	}

	// 5. Now there are ZERO open goals and ZERO active intents (goalless scenario).
	// Notifying the task MUST NOT auto-finish it — planner MUST execute round 2!
	if open, _ := task.Store.HasOpenGoal(); open {
		t.Fatal("expected zero open goals before round 2")
	}
	if active, _ := task.Store.HasActiveIntent(); active {
		t.Fatal("expected zero active intents before round 2")
	}
	task.Notify()

	select {
	case <-round2Done:
	case <-time.After(10 * time.Second):
		t.Fatal("bounty planner did NOT run round 2 when zero open goals / zero intents existed (goalless branch likely blocked it)")
	}
	waitUntil(t, 5*time.Second, "round 2 settled", func() bool { return e.inflightCount(task.ID) == 0 })
	if st := m.TaskStatus(task.ID); isTerminalStatus(st) {
		t.Fatalf("bounty task wrongly auto-finished on goalless round 2: status=%q", st)
	}

	// 6. Campaign stop hook (for T8/T9) blocks subsequent planner rounds cleanly.
	e.markCampaignStopping(task.ID)
	callsBefore := pProv.callCount()
	task.Notify()
	time.Sleep(150 * time.Millisecond)
	if got := pProv.callCount(); got != callsBefore {
		t.Fatalf("planner ran while campaignStopping hook was set: before=%d after=%d", callsBefore, got)
	}
	e.clearCampaignStopping(task.ID)
}

func TestBountyProveGoalAndGoalMetDirectToolBehaviorWithDB(t *testing.T) {
	m, err := NewManager(testTempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	campID := setupCampaignTestFixture(t, m)
	task, err := m.CreateTaskWithOptions("bounty tool check", "goal", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeBounty,
		CampaignID:     &campID,
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	goalID, err := task.Store.AddGoal(map[string]any{"text": "only goal"}, "system")
	if err != nil {
		t.Fatalf("AddGoal: %v", err)
	}
	factID, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "proof"}, 5, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatalf("AddNode: %v", err)
	}

	tsx := agent.NewToolSet(task.Store, "planner")
	tsx.SetEngagementMode(db.EngagementModeBounty)

	// prove_goal marks goal met in graph, but does NOT set GoalMet=true.
	in, _ := json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": factID, "reason": "confirmed"})
	res, err := tsx.ProveGoalTool().Call(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("prove_goal error: %v", err)
	}
	if res.IsError {
		t.Fatalf("prove_goal returned tool error: %s", res.Flatten())
	}
	if tsx.GoalMet {
		t.Fatal("bounty prove_goal must NOT set GoalMet=true")
	}
	node, err := task.Store.GetNode(goalID)
	if err != nil || node == nil || node.State != "met" {
		t.Fatalf("bounty prove_goal did not mark goal as met in graph: node=%+v err=%v", node, err)
	}

	// goal_met returns clear error and leaves GoalMet=false.
	gmRes, err := tsx.GoalMetTool().Call(context.Background(), json.RawMessage(`{"reason":"done"}`), nil)
	if err != nil {
		t.Fatalf("goal_met error: %v", err)
	}
	if !gmRes.IsError || tsx.GoalMet {
		t.Fatalf("bounty goal_met must refuse and keep GoalMet=false: IsError=%v GoalMet=%v text=%q", gmRes.IsError, tsx.GoalMet, gmRes.Flatten())
	}
}

func TestPentestRegressionGoalMetDoneAndCancelWorker(t *testing.T) {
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
	agent.ToolAugment = nil
	agent.ToolResolve = nil

	task, err := m.CreateTask("pentest regression", "get flag", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask pentest: %v", err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	goalID, err := task.Store.AddGoal(map[string]any{"text": "capture flag"}, "system")
	if err != nil {
		t.Fatalf("AddGoal: %v", err)
	}
	factID, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "flag{123}"}, 5, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatalf("AddNode: %v", err)
	}

	e := NewEngine(m)
	e.debounce = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		e.StopTask(task.ID)
	})

	workerExecCtx := e.execContextFor(ctx, task.ID)

	pProv := &scriptedProvider{
		step: func(call int, _ llm.CompletionRequest) []llm.StreamEvent {
			if call == 1 {
				return toolUseEvents("tu_pentest_prove", "prove_goal", map[string]any{
					"goal_id":     goalID,
					"evidence_id": factID,
					"reason":      "captured flag",
				})
			}
			return textEndTurnEvents("done")
		},
	}

	pl := agent.NewPlanner(pProv, "fake-model", testTempDir(t), nil, 0, 4)
	pl.SetNonStreaming(func() bool { return true })
	pl.SetEngagementMode(func() string { return task.lifecycleSnapshot().EngagementMode })
	wk := agent.NewWorker(&scriptedProvider{}, "fake-model", testTempDir(t), nil, 0, 2)
	wk.SetNonStreaming(func() bool { return true })

	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return pl, wk })
	e.Run(ctx, task)

	// Pentest task MUST transition to "done" and cancel active workers with AbortGoalMet.
	waitUntil(t, 10*time.Second, "pentest task transitions to done", func() bool {
		return m.TaskStatus(task.ID) == "done"
	})
	waitUntil(t, 5*time.Second, "pentest worker exec context cancelled", func() bool {
		return workerExecCtx.Err() != nil
	})
	if code, _, _, ok := agent.AbortReason(workerExecCtx); !ok || code != "goal_met" {
		t.Fatalf("pentest cancel cause=%q ok=%v, want goal_met", code, ok)
	}

	// Pentest without TimeoutSeconds preserves historical behavior: first_run_at stays nil.
	taskNum, _ := parseTaskID(task.ID)
	pt, err := m.pg.GetTask(taskNum)
	if err != nil || pt == nil {
		t.Fatalf("GetTask: %v", err)
	}
	if pt.FirstRunAt != nil {
		t.Fatalf("pentest task with TimeoutSeconds=0 should preserve no-op stampFirstRun, got first_run_at=%v", pt.FirstRunAt)
	}
}

func TestPentestRegressionGoallessAutoFinishes(t *testing.T) {
	m, err := NewManager(testTempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	task, err := m.CreateTask("pentest goalless", "manual intent task", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	// No goals, no active intents.
	e := NewEngine(m)
	e.debounce = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		e.StopTask(task.ID)
	})

	pProv := &scriptedProvider{}
	pl := agent.NewPlanner(pProv, "fake-model", testTempDir(t), nil, 0, 2)
	wk := agent.NewWorker(&scriptedProvider{}, "fake-model", testTempDir(t), nil, 0, 2)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return pl, wk })
	e.Run(ctx, task)

	waitUntil(t, 10*time.Second, "goalless pentest auto-done", func() bool {
		return m.TaskStatus(task.ID) == "done"
	})
	if calls := pProv.callCount(); calls != 0 {
		t.Fatalf("goalless pentest should not call LLM planner, got %d calls", calls)
	}
}

func TestLegacyTimeoutStillTimesOutAndDoesNotConvertBountyToDone(t *testing.T) {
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
	agent.ToolAugment = nil
	agent.ToolResolve = nil

	campID := setupCampaignTestFixture(t, m)

	// 1. Bounty task with legacy timeout_seconds=1: even if final planner round proves
	//    the only goal, settleTask MUST persist status="timeout", NEVER "done".
	bountyTask, err := m.CreateTaskWithOptions("bounty timeout", "hunt", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeBounty,
		CampaignID:     &campID,
		TimeoutSeconds: 1,
	})
	if err != nil {
		t.Fatalf("CreateTask bounty timeout: %v", err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(bountyTask.ID, DeleteTaskOptions{}) })

	bGoalID, err := bountyTask.Store.AddGoal(map[string]any{"text": "bounty milestone"}, "system")
	if err != nil {
		t.Fatalf("AddGoal: %v", err)
	}
	bFactID, err := bountyTask.Store.AddNode(db.KindFact, map[string]any{"summary": "bounty evidence"}, 5, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatalf("AddNode: %v", err)
	}

	e := NewEngine(m)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		e.StopTask(bountyTask.ID)
	})

	bProv := &scriptedProvider{
		step: func(call int, _ llm.CompletionRequest) []llm.StreamEvent {
			if call == 1 {
				return toolUseEvents("tu_bounty_final", "prove_goal", map[string]any{
					"goal_id":     bGoalID,
					"evidence_id": bFactID,
					"reason":      "final milestone",
				})
			}
			return textEndTurnEvents("settled")
		},
	}
	bPl := agent.NewPlanner(bProv, "fake-model", testTempDir(t), nil, 0, 3)
	bPl.SetNonStreaming(func() bool { return true })
	bPl.SetEngagementMode(func() string { return bountyTask.lifecycleSnapshot().EngagementMode })
	bWk := agent.NewWorker(&scriptedProvider{}, "fake-model", testTempDir(t), nil, 0, 1)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return bPl, bWk })

	e.stampFirstRun(bountyTask)
	e.settleTask(ctx, bountyTask)

	if st := m.TaskStatus(bountyTask.ID); st != "timeout" {
		t.Fatalf("bounty settleTask status=%q, want timeout (must never convert bounty timeout to done)", st)
	}
	bNum, _ := parseTaskID(bountyTask.ID)
	if pt, err := m.pg.GetTask(bNum); err != nil || pt == nil || pt.Status != "timeout" {
		t.Fatalf("persisted bounty timeout task=%+v err=%v, want status=timeout", pt, err)
	}
	// Milestone should still have been marked met in graph.
	if g, err := bountyTask.Store.GetNode(bGoalID); err != nil || g == nil || g.State != "met" {
		t.Fatalf("final bounty planner round did not mark milestone met: node=%+v err=%v", g, err)
	}

	// 2. Pentest task with legacy timeout_seconds=1 and unmet goal -> status="timeout".
	pentestTask, err := m.CreateTask("pentest timeout", "unmet goal", nil, 1, 0)
	if err != nil {
		t.Fatalf("CreateTask pentest timeout: %v", err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(pentestTask.ID, DeleteTaskOptions{}) })
	_, _ = pentestTask.Store.AddGoal(map[string]any{"text": "still open"}, "system")

	e2 := NewEngine(m)
	t.Cleanup(func() { e2.StopTask(pentestTask.ID) })
	pPl := agent.NewPlanner(&scriptedProvider{}, "fake-model", testTempDir(t), nil, 0, 2)
	pPl.SetNonStreaming(func() bool { return true })
	pPl.SetEngagementMode(func() string { return pentestTask.lifecycleSnapshot().EngagementMode })
	e2.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return pPl, bWk })
	e2.stampFirstRun(pentestTask)
	e2.settleTask(ctx, pentestTask)

	if st := m.TaskStatus(pentestTask.ID); st != "timeout" {
		t.Fatalf("pentest settleTask status=%q, want timeout", st)
	}
}

func TestBountyPriorityFrontierOrderingAndPromptDirective(t *testing.T) {
	// Prompt directive check (CA-18): bounty planner default instructs priority 0-10
	// by value, rubric, and known issues without mutating pentest default.
	bountyTmpl, ok := agent.BuiltinPromptForMode("planner", db.EngagementModeBounty)
	if !ok {
		t.Fatal("missing bounty default prompt for planner")
	}
	for _, want := range []string{"priority", "0-10", "rubric", "known issues"} {
		if !strings.Contains(bountyTmpl, want) {
			t.Fatalf("bounty planner default missing prioritization directive %q", want)
		}
	}

	m, err := NewManager(testTempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	campID := setupCampaignTestFixture(t, m)
	task, err := m.CreateTaskWithOptions("priority test", "prioritize high value", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeBounty,
		CampaignID:     &campID,
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	// Add low-priority intent FIRST (priority 3), then high-priority intent (priority 9).
	lowID, err := task.Store.AddIntent(map[string]any{"summary": "low value recon"}, 3, nil, "planner")
	if err != nil {
		t.Fatalf("AddIntent low: %v", err)
	}
	highID, err := task.Store.AddIntent(map[string]any{"summary": "critical auth bypass"}, 9, nil, "planner")
	if err != nil {
		t.Fatalf("AddIntent high: %v", err)
	}
	// Tie on priority 9: earlier id wins (priority DESC, id ASC).
	highID2, err := task.Store.AddIntent(map[string]any{"summary": "second critical ssrf"}, 9, nil, "planner")
	if err != nil {
		t.Fatalf("AddIntent high2: %v", err)
	}

	e := NewEngine(m)
	first := e.claimNext(task, "work#1")
	second := e.claimNext(task, "work#2")
	third := e.claimNext(task, "work#3")
	if first == nil || first.ID != highID {
		t.Fatalf("first claimed=%+v, want priority-9 intent #%d", first, highID)
	}
	if second == nil || second.ID != highID2 {
		t.Fatalf("second claimed=%+v, want second priority-9 intent #%d", second, highID2)
	}
	if third == nil || third.ID != lowID {
		t.Fatalf("third claimed=%+v, want priority-3 intent #%d", third, lowID)
	}
}
