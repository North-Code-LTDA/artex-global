package redteam

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestNoTouchMatchingAndTechniqueValidation(t *testing.T) {
	entries := []string{"10.0.0.0/8", "192.168.1.10", "*.prod.example", "secret.internal"}
	for _, target := range []string{"10.20.30.40", "https://10.1.2.3:8443/x", "//10.1.2.3/x", "192.168.1.10", "api.prod.example", "https://deep.api.prod.example/path", "secret.internal"} {
		if ok, _ := MatchNoTouch(entries, target); !ok {
			t.Fatalf("target %q should match no-touch", target)
		}
	}
	for _, target := range []string{"https://app.example/login", "8.8.8.8", "notprod.example"} {
		if ok, rule := MatchNoTouch(entries, target); ok {
			t.Fatalf("target %q unexpectedly matched no-touch %q", target, rule)
		}
	}
	// Malformed/protocol-broken targets are fail-closed for matching and rejected by technique validation.
	if ok, _ := MatchNoTouch(entries, "http:/10.1.2.3"); !ok {
		t.Fatal("malformed target should fail closed as matched")
	}
	if _, _, _, _, _, _, err := NormalizeTechnique("T1078", "", "", "", "http:/10.1.2.3", "", nil); err == nil {
		t.Fatal("malformed technique target accepted")
	}
	// IPv6 no-touch rule with brackets and target with port.
	if ok, _ := MatchNoTouch([]string{"[2001:db8::1]"}, "http://[2001:db8::1]:8443/x"); !ok {
		t.Fatal("bracketed IPv6 no-touch did not match IPv6 target with port")
	}
	// CIDR target overlapping/contained in no-touch rules matches (no path truncation bypass).
	for _, tc := range []struct{ target, rule string }{
		{"10.0.0.0/8", "10.1.0.0/16"},
		{"10.1.2.0/24", "10.0.0.0/8"},
		{"2001:db8::/32", "2001:db8:1::/48"},
	} {
		if ok, _ := MatchNoTouch([]string{tc.rule}, tc.target); !ok {
			t.Fatalf("CIDR target %q should match no-touch rule %q", tc.target, tc.rule)
		}
	}
	if _, _, _, _, _, _, err := NormalizeTechnique("T1078", "", "", "", "10.0.0.0/8", "", []string{"10.1.0.0/16"}); err == nil {
		t.Fatal("CIDR target covering no-touch rule accepted")
	}
	id, tactic, phase, status, target, notes, err := NormalizeTechnique("t1078", "", "", "", "https://app.example/login", " valid logon ", entries)
	if err != nil || id != "T1078" || tactic != "initial_access" || phase != "initial_access" || status != "planned" || target != "https://app.example/login" || notes != "valid logon" {
		t.Fatalf("normalize known technique: id=%q tactic=%q phase=%q status=%q target=%q notes=%q err=%v", id, tactic, phase, status, target, notes, err)
	}
	if _, _, _, _, _, _, err := NormalizeTechnique("T1078", "", "", "", "10.1.2.3", "", entries); err == nil {
		t.Fatal("no-touch target accepted")
	}
	if _, _, _, _, _, _, err := NormalizeTechnique("BAD", "", "", "", "", "", nil); err == nil {
		t.Fatal("bad technique id accepted")
	}
	if _, _, _, _, _, _, err := NormalizeTechnique("T1021", "", "objective", "", "", "", nil); err == nil {
		t.Fatal("phase/tactic mismatch accepted")
	}
	if id, tactic, phase, _, _, _, err := NormalizeTechnique("T9999", "discovery", "", "", "", "", nil); err != nil || id != "T9999" || tactic != "discovery" || phase != "initial_access" {
		t.Fatalf("custom valid technique failed: %q %q %q err=%v", id, tactic, phase, err)
	}
	if _, _, _, _, _, _, err := NormalizeTechnique("T9999", "", "", "", "", "", nil); err == nil {
		t.Fatal("unknown technique without tactic accepted")
	}
}

func TestPlanPhaseGraphCleanupBudgetAndReport(t *testing.T) {
	if err := ValidatePhaseTransition("recon", "initial_access"); err != nil {
		t.Fatalf("forward phase: %v", err)
	}
	if err := ValidatePhaseTransition("pivot", "recon"); err == nil {
		t.Fatal("backward phase accepted")
	}
	plan := &db.RedTeamPlan{
		TaskID: 7, Phase: "recon", Status: "active",
		Objectives: []string{"Obtain authorized initial access"},
		RoE:        db.RedTeamRoE{NoTouch: []string{"*.prod.example"}, WindowStart: "2026-12-26T09:00:00-03:00", WindowEnd: "2026-12-26T18:00:00-03:00", Timezone: "America/Sao_Paulo"},
		OpSec:      db.RedTeamOpSec{Level: "high", EvidenceRedaction: true, CleanupRequired: true},
		Budget:     db.RedTeamBudget{MaxActions: 2, MaxTechniques: 2, MaxFindings: 5}, Deconfliction: "team/eng-1",
	}
	if err := ValidatePlan(plan); err != nil {
		t.Fatalf("valid plan rejected: %v", err)
	}
	bad := *plan
	bad.RoE.WindowEnd = "2026-12-26T08:00:00-03:00"
	if err := ValidatePlan(&bad); err == nil {
		t.Fatal("window end before start accepted")
	}
	bad = *plan
	bad.OpSec.Level = "extreme"
	if err := ValidatePlan(&bad); err == nil {
		t.Fatal("bad opsec level accepted")
	}
	bad = *plan
	bad.Deconfliction = "bad space"
	if err := ValidatePlan(&bad); err == nil {
		t.Fatal("bad deconfliction accepted")
	}
	bad = *plan
	bad.RoE.NoTouch = []string{"http:/10.1.2.3"}
	if err := ValidatePlan(&bad); err == nil {
		t.Fatal("malformed no_touch rule accepted")
	}
	if err := ValidateGraphNode("credential", "acct", "high", "vault://eng/cred1", map[string]any{"role": "tester"}); err != nil {
		t.Fatalf("valid graph node rejected: %v", err)
	}
	if err := ValidateGraphNode("credential", "acct", "high", "", nil); err == nil {
		t.Fatal("credential without secret_ref accepted")
	}
	for _, rawRef := range []string{"raw password with spaces", "hunter2", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturevalue"} {
		if err := ValidateGraphNode("credential", "acct", "high", rawRef, nil); err == nil {
			t.Fatalf("raw secret_ref %q accepted", rawRef)
		}
	}
	for _, attrs := range []map[string]any{
		{"password": "hunter2"},
		{"auth": "hunter2"},
		{"Auth": "x"},
		{"pass": "hunter2"},
		{"passwd": "hunter2"},
		{"cred": "hunter2"},
		{"creds": "hunter2"},
		{"secretKey": "hunter2"},
		{"bearer": "abc"},
		{"jwt": "abc"},
		{"pin": "1234"},
		{"recovery": "abc"},
		{"cfg": map[string]any{"password": "hunter2"}},
		{"nested": []any{"x"}},
		{"note": "password=hunter2"},
		{"note": "ghp_1234567890abcdefghijklmnopqrstuvwxyz"},
	} {
		if err := ValidateGraphNode("loot", "proof", "medium", "", attrs); err == nil {
			t.Fatalf("sensitive/nested attribute accepted: %v", attrs)
		}
	}
	if err := ValidateCleanup("remove upload", "app.example", "pending", ""); err != nil {
		t.Fatalf("cleanup rejected: %v", err)
	}
	if err := ValidateCleanup("", "", "verified", ""); err == nil {
		t.Fatal("empty cleanup action accepted")
	}
	techs := []*db.RedTeamTechnique{{ID: 1, TaskID: 7, TechniqueID: "T1078", Tactic: "initial_access", Phase: "initial_access", Status: "executed", Target: "https://app.example"}}
	cleanup := []*db.RedTeamCleanupItem{{ID: 2, TaskID: 7, Action: "remove upload", Status: "pending"}}
	usage := ComputeUsage(plan, techs, cleanup, 2, 1)
	if usage.Actions != 1 || usage.Techniques != 1 || usage.CleanupPending != 1 {
		t.Fatalf("unexpected usage: %+v", usage)
	}
	if err := BudgetExceeded(plan, usage); err != nil {
		t.Fatalf("budget within limits: %v", err)
	}
	over := usage
	over.Techniques = 3
	if err := BudgetExceeded(plan, over); err == nil {
		t.Fatal("budget exceeded not detected")
	}
	if err := ValidateCompletion(plan, techs, cleanup); err == nil {
		t.Fatal("completion allowed with pending cleanup")
	}
	cleanup[0].Status = "verified"
	if err := ValidateCompletion(plan, techs, cleanup); err != nil {
		t.Fatalf("completion with verified cleanup rejected: %v", err)
	}
	plan.RoE.Notes = "line <script>alert(1)</script>"
	nodes := []*db.RedTeamNode{{ID: 1, TaskID: 7, Kind: "credential", Label: "acct<script>x</script>|pipe", Confidence: "high", SecretRef: "vault://eng/cred1"}}
	techs[0].Notes = "see [link](http://evil.example) | pipe"
	cleanup[0].Action = "remove <b>upload</b>"
	md := RenderMarkdown(plan, techs, nodes, cleanup, 1)
	for _, want := range []string{"# Relatório Red Team", "team/eng-1", "T1078", "vault://eng/cred1", "remove", "Total de findings"} {
		if !strings.Contains(md, want) {
			t.Fatalf("report missing %q:\n%s", want, md)
		}
	}
	for _, raw := range []string{"<script>", "[link](http://evil.example)", "<b>upload</b>", "acct<script>"} {
		if strings.Contains(md, raw) {
			t.Fatalf("report contains unescaped %q:\n%s", raw, md)
		}
	}
	sum := Summary(plan, techs, nodes, cleanup, 1)
	if sum["deconfliction"] != "team/eng-1" {
		t.Fatalf("summary missing deconfliction: %v", sum)
	}
}
