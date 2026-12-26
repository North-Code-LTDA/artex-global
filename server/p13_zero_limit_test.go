package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestP13ZeroLimitAgentDefaultsAndMigration(t *testing.T) {
	f := newP4Fixture(t)
	pg := f.pg
	// Isolate from any operator/test edits left in the shared DB; the migration
	// behavior below is then exercised explicitly for the verifier defaults.
	for _, key := range []string{"goals", "planner", "mainagent", "worker", "auto", db.FindingVerifierAgentKey} {
		if _, err := pg.Exec(`UPDATE agents SET max_turns=0, run_seconds=0 WHERE key=$1`, key); err != nil {
			t.Fatal(err)
		}
	}
	for _, key := range []string{"goals", "planner", "mainagent", "worker", "auto", "verifier"} {
		a, err := pg.GetAgentByKey(key)
		if err != nil || a == nil {
			t.Fatalf("get agent %s: %v %v", key, a, err)
		}
		if a.MaxTurns != 0 || a.RunSecs != 0 {
			t.Fatalf("agent %s expected unlimited defaults (0/0), got max_turns=%d run_seconds=%d", key, a.MaxTurns, a.RunSecs)
		}
	}
	if v, ok, err := pg.GetSetting("p13_zero_limit_defaults_v1"); err != nil || !ok || v != "true" {
		t.Fatalf("p13_zero_limit_defaults_v1=%q ok=%v err=%v", v, ok, err)
	}
	if v, ok, err := pg.GetSetting("p13_verifier_zero_limit_v1"); err != nil || !ok || v != "true" {
		t.Fatalf("p13_verifier_zero_limit_v1=%q ok=%v err=%v", v, ok, err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`UPDATE agents SET max_turns=0, run_seconds=0 WHERE key='verifier'`)
		_, _ = pg.Exec(`INSERT INTO settings(key,value) VALUES ('p13_verifier_zero_limit_v1','true') ON CONFLICT(key) DO UPDATE SET value='true'`)
	})

	// Legacy verifier defaults (8/300) are migrated lazily to 0/0.
	if _, err := pg.Exec(`UPDATE agents SET max_turns=8, run_seconds=300 WHERE key='verifier'`); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`DELETE FROM settings WHERE key='p13_verifier_zero_limit_v1'`); err != nil {
		t.Fatal(err)
	}
	if err := f.s.seedFindingVerifier(); err != nil {
		t.Fatalf("seedFindingVerifier migration: %v", err)
	}
	a, err := pg.GetAgentByKey("verifier")
	if err != nil || a == nil || a.MaxTurns != 0 || a.RunSecs != 0 {
		t.Fatalf("legacy verifier 8/300 not migrated: %+v err=%v", a, err)
	}

	// Non-default operator edits on both axes are preserved.
	if _, err := pg.Exec(`UPDATE agents SET max_turns=12, run_seconds=450 WHERE key='verifier'`); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`DELETE FROM settings WHERE key='p13_verifier_zero_limit_v1'`); err != nil {
		t.Fatal(err)
	}
	if err := f.s.seedFindingVerifier(); err != nil {
		t.Fatalf("seedFindingVerifier preserve migration: %v", err)
	}
	a, err = pg.GetAgentByKey("verifier")
	if err != nil || a == nil || a.MaxTurns != 12 || a.RunSecs != 450 {
		t.Fatalf("operator verifier config not preserved: %+v err=%v", a, err)
	}

	// Mixed legacy/operator edit (8/450) clears only the legacy max_turns axis.
	if _, err := pg.Exec(`UPDATE agents SET max_turns=8, run_seconds=450 WHERE key='verifier'`); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`DELETE FROM settings WHERE key='p13_verifier_zero_limit_v1'`); err != nil {
		t.Fatal(err)
	}
	if err := f.s.seedFindingVerifier(); err != nil {
		t.Fatalf("seedFindingVerifier mixed migration: %v", err)
	}
	a, err = pg.GetAgentByKey("verifier")
	if err != nil || a == nil || a.MaxTurns != 0 || a.RunSecs != 450 {
		t.Fatalf("mixed legacy verifier edit not handled: %+v err=%v", a, err)
	}
}
