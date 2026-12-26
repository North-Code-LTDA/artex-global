package db

import (
	"context"
	"testing"
)

func TestBudgetTelemetryPropagatesQueryError(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	d.Close()
	if _, err := d.BudgetTelemetry(context.Background()); err == nil {
		t.Fatal("BudgetTelemetry on closed DB must propagate the query error")
	}
}
