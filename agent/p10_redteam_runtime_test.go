package agent

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestP10RedTeamRuntimeContextBuilder(t *testing.T) {
	prev := OutputLanguage
	t.Cleanup(func() { OutputLanguage = prev })
	OutputLanguage = func() string { return "en" }
	plan := &db.RedTeamPlan{
		TaskID: 7, Phase: "initial_access", Status: "active", Deconfliction: "team/eng",
		Objectives: []string{"Obtain authorized access"},
		RoE:        db.RedTeamRoE{NoTouch: []string{"10.0.0.0/8", "https://blocked.example/x"}, WindowStart: "2026-12-26T09:00:00Z", WindowEnd: "2026-12-26T18:00:00Z", Timezone: "UTC", Notes: "roe notes"},
		OpSec:      db.RedTeamOpSec{Level: "high", EvidenceRedaction: true, CleanupRequired: true, Notes: "opsec notes"},
		Budget:     db.RedTeamBudget{MaxActions: 10, MaxTechniques: 5, MaxFindings: 2},
	}
	data := RedTeamContextData{
		Role: "worker", Plan: plan,
		Techniques: []*db.RedTeamTechnique{{ID: 3, TechniqueID: "T1078", Tactic: "initial_access", Phase: "initial_access", Status: "executed", Target: "https://app.example/login"}},
		Nodes:      []*db.RedTeamNode{{ID: 4, Kind: "credential", Label: "test account", Confidence: "high", SecretRef: "vault://eng/cred1", Attributes: map[string]any{"role": "tester"}}},
		Cleanup:    []*db.RedTeamCleanupItem{{ID: 5, Action: "remove test upload", Target: "app.example", Status: "pending"}},
		Findings:   1, ScopeAvailable: true,
	}
	block := BuildRedTeamRuntimeContext(data)
	for _, want := range []string{
		"RED TEAM RUNTIME CONTEXT", "initial_access", "team/eng", "Obtain authorized access",
		"10.0.0.0/8", "https://blocked.example/x", "2026-12-26T09:00:00Z", "UTC",
		"OPSEC", "high", "Budget: actions 1/10", "Cleanup: 1 total", "1 pending",
		"T1078", "vault://eng/cred1", "remove test upload", "redteam_record_technique",
		"redteam_advance_phase", "redteam_record_node", "redteam_record_cleanup",
		"Actually execute", "report_finding", "secret_ref",
	} {
		if !strings.Contains(block, want) {
			t.Fatalf("EN redteam context missing %q:\n%s", want, block)
		}
	}
	data.ScopeAvailable = false
	noScope := BuildRedTeamRuntimeContext(data)
	if !strings.Contains(noScope, "Derived scope: ABSENT") || !strings.Contains(noScope, "fail-closed") {
		t.Fatalf("no-scope context must be explicit fail-closed:\n%s", noScope)
	}
	if nilBlock := BuildRedTeamRuntimeContext(RedTeamContextData{}); !strings.Contains(nilBlock, "fail-closed") {
		t.Fatalf("nil plan must fail closed:\n%s", nilBlock)
	}
	// Legacy persisted secrets are redacted before injection.
	legacy := *plan
	legacy.RoE.Notes = "password=LegacySecreta123 https://user:pass@host/x"
	legacy.OpSec.Notes = "token=LegacyToken123"
	legacy.Objectives = []string{"objective password=ObjSecret"}
	legacyTech := []*db.RedTeamTechnique{{ID: 9, TechniqueID: "T1595", Tactic: "reconnaissance", Phase: "recon", Status: "planned", Notes: "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig"}}
	legacyNodes := []*db.RedTeamNode{{ID: 10, Kind: "credential", Label: "vault://user:SenhaReal", Confidence: "high", SecretRef: "vault://eng/ok"}}
	legacyCleanup := []*db.RedTeamCleanupItem{{ID: 11, Action: "remove", Status: "pending", Note: "password=CleanupSecret"}}
	blockLegacy := BuildRedTeamRuntimeContext(RedTeamContextData{Role: "worker", Plan: &legacy, Techniques: legacyTech, Nodes: legacyNodes, Cleanup: legacyCleanup})
	for _, raw := range []string{"LegacySecreta123", "LegacyToken123", "ObjSecret", "user:pass@host", "eyJhbGci", "SenhaReal", "CleanupSecret"} {
		if strings.Contains(blockLegacy, raw) {
			t.Fatalf("runtime context leaked legacy secret %q: %s", raw, blockLegacy)
		}
	}
	OutputLanguage = func() string { return "pt-BR" }
	pt := BuildRedTeamRuntimeContext(data)
	for _, want := range []string{"CONTEXTO RUNTIME RED TEAM", "Fase atual", "OPSEC", "Orçamento", "limpeza", "report_finding"} {
		if !strings.Contains(pt, want) {
			t.Fatalf("PT redteam context missing %q:\n%s", want, pt)
		}
	}
}

func TestP10ChatInjectsRedTeamRuntimeContext(t *testing.T) {
	t.Cleanup(func() {
		OutputLanguage = nil
		PromptOverride = nil
		PromptModeOverride = nil
		ToolAugment = nil
		ToolResolve = nil
	})
	OutputLanguage = func() string { return "en" }
	PromptOverride = func(string) (string, bool) { return "", false }
	PromptModeOverride = func(string, string) (string, bool) { return "", false }
	ToolAugment = nil
	ToolResolve = nil
	prov := &captureSystemPromptProvider{}
	ca := NewChatAgent(prov, "test", t.TempDir(), nil, 10000)
	ca.SetRedTeamContext(func(_ context.Context, role string) string {
		if role != "reporter" {
			return ""
		}
		return "\n\nMARKER_P10_REDTEAM_CONTEXT"
	})
	pentestCtx := WithRunInfo(context.Background(), RunInfo{EngagementMode: db.EngagementModePentest})
	if _, err := ca.Chat(pentestCtx, "reporter", "s-p10-normal", "hi", 1, 5*time.Second, false, nil); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(prov.lastSystem, "\n"), "MARKER_P10_REDTEAM_CONTEXT") {
		t.Fatal("pentest chat received redteam runtime context")
	}
	rtCtx := WithRunInfo(context.Background(), RunInfo{TaskID: 9, EngagementMode: db.EngagementModeRedteam})
	if _, err := ca.Chat(rtCtx, "reporter", "s-p10-rt", "hi", 1, 5*time.Second, false, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(prov.lastSystem, "\n"), "MARKER_P10_REDTEAM_CONTEXT") {
		t.Fatal("redteam chat did not receive runtime context")
	}
}
