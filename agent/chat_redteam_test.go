package agent

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestChatSystemRedTeamAddendum(t *testing.T) {
	t.Cleanup(func() { OutputLanguage = nil })
	OutputLanguage = func() string { return "en" }
	normal := chatSystemForMode("custom-agent", "/data", "/work", db.EngagementModePentest)
	for _, banned := range []string{"RED TEAM MODE", "ATT&CK", "OPSEC"} {
		if strings.Contains(normal, banned) {
			t.Fatalf("pentest chat must not receive redteam addendum %q: %q", banned, normal)
		}
	}
	rt := chatSystemForMode("custom-agent", "/data", "/work", db.EngagementModeRedteam)
	for _, want := range []string{"RED TEAM MODE", "ATT&CK", "OPSEC", "cleanup", "Cleanup"} {
		if !strings.Contains(rt, want) {
			t.Fatalf("redteam chat prompt missing %q: %q", want, rt)
		}
	}
	if strings.Index(rt, "RED TEAM MODE") > strings.Index(rt, "OUTPUT LANGUAGE RULE") {
		t.Fatalf("redteam addendum must come before output-language tail")
	}
	// pt-BR variant is localized too.
	OutputLanguage = func() string { return "pt-BR" }
	rtPT := chatSystemForMode("custom-agent", "/data", "/work", db.EngagementModeRedteam)
	for _, want := range []string{"MODO RED TEAM", "ATT&CK", "OPSEC", "limpeza"} {
		if !strings.Contains(rtPT, want) {
			t.Fatalf("redteam pt-BR chat prompt missing %q", want)
		}
	}
}

func TestChatPathRedTeamAddendumInjected(t *testing.T) {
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

	normalCtx := WithRunInfo(context.Background(), RunInfo{EngagementMode: db.EngagementModePentest})
	if _, err := ca.Chat(normalCtx, "reporter", "s-normal", "hi", 1, 5*time.Second, false, nil); err != nil {
		t.Fatalf("normal chat: %v", err)
	}
	normalSys := strings.Join(prov.lastSystem, "\n")
	if strings.Contains(normalSys, "RED TEAM MODE") || strings.Contains(normalSys, "ATT&CK") {
		t.Fatalf("pentest Chat received redteam addendum: %q", normalSys[:min(len(normalSys), 300)])
	}

	rtCtx := WithRunInfo(context.Background(), RunInfo{EngagementMode: db.EngagementModeRedteam})
	if _, err := ca.Chat(rtCtx, "reporter", "s-redteam", "hi", 1, 5*time.Second, false, nil); err != nil {
		t.Fatalf("redteam chat: %v", err)
	}
	rtSys := strings.Join(prov.lastSystem, "\n")
	for _, want := range []string{"RED TEAM MODE", "ATT&CK", "OPSEC", "cleanup"} {
		if !strings.Contains(rtSys, want) {
			t.Fatalf("redteam Chat system prompt missing %q", want)
		}
	}
}
