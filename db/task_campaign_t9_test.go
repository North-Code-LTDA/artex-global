package db

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestTaskCampaignProgressStopAndResume(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	f := setupBudgetFixture(t, d, Budget{TimeSeconds: 3600, MaxTokens: 100000}, &TaskBudget{MaxTokens: 100})
	task := createBountyTaskForFixture(t, f, "t9 progress", nil)
	store := d.Exploration(task.ExplorationID)
	ctx := context.Background()

	// New fact updates last_progress_at.
	st0, err := d.GetTaskCampaignState(task.ID)
	if err != nil || st0 == nil {
		t.Fatalf("initial state: %v %v", st0, err)
	}
	if _, err := store.AddNode(KindFact, map[string]any{"summary": "fact progress"}, 5, "confirmed", "test", nil); err != nil {
		t.Fatalf("AddNode fact: %v", err)
	}
	st1, err := d.GetTaskCampaignState(task.ID)
	if err != nil || st1.LastProgressAt == nil {
		t.Fatalf("fact did not touch progress: %+v %v", st1, err)
	}

	// Goal marked met updates last_progress_at.
	goalID, err := store.AddGoal(map[string]any{"text": "goal"}, "test")
	if err != nil {
		t.Fatalf("AddGoal: %v", err)
	}
	time.Sleep(5 * time.Millisecond)
	if err := store.SetNodeState(goalID, "met"); err != nil {
		t.Fatalf("SetNodeState met: %v", err)
	}
	st2, err := d.GetTaskCampaignState(task.ID)
	if err != nil || st2.LastProgressAt == nil || !st2.LastProgressAt.After(*st1.LastProgressAt) {
		t.Fatalf("goal met did not touch progress: %+v %v", st2, err)
	}

	// Stagnation cannot stop while an open/running intent exists.
	intentID, err := store.AddIntent(map[string]any{"summary": "active"}, 1, nil, "planner")
	if err != nil {
		t.Fatalf("AddIntent: %v", err)
	}
	if won, _, _, err := d.StopTaskCampaign(ctx, task.ID, StopReasonStagnated, nil); err != nil || won {
		t.Fatalf("stagnation stop with active intent: won=%v err=%v, want false/nil", won, err)
	}
	if err := store.SetNodeState(intentID, "done"); err != nil {
		t.Fatalf("SetNodeState intent: %v", err)
	}

	// With zero active intents the stop wins once; repeat is idempotent.
	won, _, _, err := d.StopTaskCampaign(ctx, task.ID, StopReasonStagnated, nil)
	if err != nil || !won {
		t.Fatalf("stagnation stop: won=%v err=%v", won, err)
	}
	won2, _, _, err := d.StopTaskCampaign(ctx, task.ID, StopReasonStagnated, nil)
	if err != nil || won2 {
		t.Fatalf("second stagnation stop must lose: won=%v err=%v", won2, err)
	}
	stopped, _ := d.GetTaskCampaignState(task.ID)
	if stopped.StopReason != StopReasonStagnated || stopped.StoppedAt == nil {
		t.Fatalf("state not stopped: %+v", stopped)
	}

	// Resume of stagnation requires a hint or reset.
	if _, err := d.ResumeTaskCampaign(ctx, task.ID, TaskCampaignResumeInput{}); !errors.Is(err, ErrValidation) {
		t.Fatalf("empty resume err=%v, want validation", err)
	}
	updated, err := d.ResumeTaskCampaign(ctx, task.ID, TaskCampaignResumeInput{Hint: "try another angle", ResetStagnation: true})
	if err != nil {
		t.Fatalf("ResumeTaskCampaign: %v", err)
	}
	if updated.Status != "running" {
		t.Fatalf("status after resume=%q, want running", updated.Status)
	}
	resumed, _ := d.GetTaskCampaignState(task.ID)
	if resumed.StopReason != "" || resumed.StoppedAt != nil || resumed.LastProgressAt == nil {
		t.Fatalf("state after resume not clean: %+v", resumed)
	}
	history, err := d.ListTaskCampaignStops(task.ID)
	if err != nil || len(history) == 0 || history[0].ResumedAt == nil {
		t.Fatalf("history not closed: %+v %v", history, err)
	}
	hints, err := store.ListByKind(KindHint, 10)
	if err != nil || len(hints) == 0 {
		t.Fatalf("resume hint not stored: %v %v", hints, err)
	}
}

func TestResumeTaskCampaignRequiresBudgetIncrement(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	f := setupBudgetFixture(t, d, Budget{TimeSeconds: 3600, MaxTokens: 1000}, &TaskBudget{MaxTokens: 100})
	task := createBountyTaskForFixture(t, f, "t9 budget resume", nil)
	ctx := context.Background()
	if _, err := d.Exec(`UPDATE task_campaign_state SET tokens_consumed=100 WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	won, _, _, err := d.StopTaskCampaign(ctx, task.ID, StopReasonBudgetTokensExhausted, nil)
	if err != nil || !won {
		t.Fatalf("stop budget: won=%v err=%v", won, err)
	}
	if _, err := d.ResumeTaskCampaign(ctx, task.ID, TaskCampaignResumeInput{Hint: "no budget"}); !errors.Is(err, ErrValidation) {
		t.Fatalf("resume without budget err=%v, want validation", err)
	}
	inc := int64(50)
	updated, err := d.ResumeTaskCampaign(ctx, task.ID, TaskCampaignResumeInput{
		AdditionalTaskBudget: &TaskBudgetPatch{MaxTokens: &inc},
	})
	if err != nil {
		t.Fatalf("resume with budget: %v", err)
	}
	if updated.Status != "running" {
		t.Fatalf("status=%q, want running", updated.Status)
	}
	st, _ := d.GetTaskCampaignState(task.ID)
	if st.EffectiveBudget.MaxTokens != 150 {
		t.Fatalf("effective max_tokens=%d, want 150", st.EffectiveBudget.MaxTokens)
	}
}
