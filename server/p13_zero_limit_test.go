package server

import "testing"

func TestP13ZeroLimitAgentDefaultsAndMigration(t *testing.T) {
	f := newP4Fixture(t)
	pg := f.pg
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
}
