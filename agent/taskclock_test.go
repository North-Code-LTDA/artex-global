package agent

import (
	"testing"
	"time"
)

func TestClampMaxDurationOwnBudgetVsTaskDeadline(t *testing.T) {
	// No task deadline: own run_seconds budget applies and is not "clamped".
	if eff, clamped := clampMaxDuration(0, 5*time.Minute); eff != 5*time.Minute || clamped {
		t.Fatalf("no deadline: eff=%v clamped=%v, want 5m/false", eff, clamped)
	}
	// Own budget shorter than remaining deadline: own budget wins, per-run wrapup.
	deadline := time.Now().Add(time.Hour).Unix()
	if eff, clamped := clampMaxDuration(deadline, 5*time.Minute); eff != 5*time.Minute || clamped {
		t.Fatalf("own budget before deadline: eff=%v clamped=%v, want 5m/false", eff, clamped)
	}
	// Task deadline sooner than own budget: deadline wins and marks clamped.
	soon := time.Now().Add(2 * time.Minute).Unix()
	eff, clamped := clampMaxDuration(soon, 5*time.Minute)
	if !clamped || eff <= 0 || eff > 2*time.Minute {
		t.Fatalf("deadline before own budget: eff=%v clamped=%v, want clamped true <=2m", eff, clamped)
	}
}
