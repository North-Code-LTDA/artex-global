package server

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestBountyStagingPureRules(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	base := db.ActiveBountyEvalRow{
		TaskID:              1,
		CampaignID:          2,
		FirstRunAt:          &t0,
		EffectiveStagnation: db.Stagnation{Enabled: true, WindowSeconds: 60},
		CampaignBudget:      db.Budget{TimeSeconds: 3600, MaxTokens: 1_000_000},
	}
	// No active intents + window elapsed => stagnated.
	if dec := evaluateBountyHardBudget(base, t0.Add(61*time.Second)); !dec.triggered || dec.reason != db.StopReasonStagnated {
		t.Fatalf("expected stagnation, got %+v", dec)
	}
	// Active intent blocks stagnation.
	withIntent := base
	withIntent.ActiveIntents = 1
	if dec := evaluateBountyHardBudget(withIntent, t0.Add(61*time.Second)); dec.triggered {
		t.Fatalf("stagnation must not trigger with active intents: %+v", dec)
	}
	// Recent progress resets the window.
	progress := t0.Add(30 * time.Second)
	withProgress := base
	withProgress.LastProgressAt = &progress
	if dec := evaluateBountyHardBudget(withProgress, t0.Add(61*time.Second)); dec.triggered {
		t.Fatalf("stagnation must not trigger after recent progress: %+v", dec)
	}
	if dec := evaluateBountyHardBudget(withProgress, t0.Add(91*time.Second)); !dec.triggered || dec.reason != db.StopReasonStagnated {
		t.Fatalf("expected stagnation after renewed window, got %+v", dec)
	}
	// Disabled stagnation never triggers.
	disabled := base
	disabled.EffectiveStagnation.Enabled = false
	if dec := evaluateBountyHardBudget(disabled, t0.Add(600*time.Second)); dec.triggered {
		t.Fatalf("disabled stagnation triggered: %+v", dec)
	}
	// Legacy timeout wins a tie with stagnation.
	deadline := t0.Add(60 * time.Second)
	tie := base
	tie.DeadlineAt = &deadline
	if dec := evaluateBountyHardBudget(tie, t0.Add(61*time.Second)); !dec.triggered || !dec.legacyTimeout {
		t.Fatalf("expected legacy timeout tie, got %+v", dec)
	}
}

func TestCampaignEvaluatorTaskBusy(t *testing.T) {
	m, err := NewManager(testTempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	e := NewEngine(m)
	ce := NewCampaignEvaluator(m, e)
	if ce.taskBusy(1) {
		t.Fatal("idle task reported busy")
	}
	if !e.beginTaskOperation("1") {
		t.Fatal("beginTaskOperation failed")
	}
	if !ce.taskBusy(1) {
		t.Fatal("in-flight operation must make task busy")
	}
	e.decInflight("1")
	e.BeginLLMCall("1")
	if !ce.taskBusy(1) {
		t.Fatal("active LLM call must make task busy")
	}
	e.EndLLMCall("1")
	if ce.taskBusy(1) {
		t.Fatal("task should be idle after operations finish")
	}
}
