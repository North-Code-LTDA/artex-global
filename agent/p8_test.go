package agent

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestP8PentestAndRedteamToolsUnlocked(t *testing.T) {
	oldAllow := BountyAllowNonProxyTools
	t.Cleanup(func() { BountyAllowNonProxyTools = oldAllow })
	BountyAllowNonProxyTools = nil

	names := []string{
		"Bash", "WebFetch", "web_search", "mcp__browser__navigate", "playwright_click",
		"browser_eval", "shell_open", "shell_send", "shell_read", "shell_close", "shell_list",
		"report_finding",
	}
	tools := make([]actool.CoreTool, 0, len(names))
	for _, n := range names {
		tools = append(tools, staticTestTool(n))
	}
	for _, mode := range []string{db.EngagementModePentest, db.EngagementModeRedteam} {
		got := filterModeDisallowedTools(mode, tools)
		if len(got) != len(tools) {
			t.Fatalf("%s mode filtered legit tools: got=%d want=%d", mode, len(got), len(tools))
		}
		for _, want := range names {
			if findTool(got, want) == nil {
				t.Fatalf("%s mode missing legit tool %s", mode, want)
			}
		}
		if RequiresSandbox(mode) {
			t.Fatalf("%s mode must not require bounty sandbox", mode)
		}
		base := append(append(actool.DefaultTools(), actool.ShellSessionTools()...), staticTestTool("WebFetch"))
		prepared := prepareBaseToolsForMode(mode, base)
		for _, want := range []string{"Bash", "WebFetch", "shell_open", "shell_send", "shell_list"} {
			tl := findTool(prepared, want)
			if tl == nil {
				t.Fatalf("%s mode dropped %s", mode, want)
			}
			if _, sandboxed := tl.(*sandboxBashTool); sandboxed {
				t.Fatalf("%s Bash wrongly sandboxed", mode)
			}
			if _, sandboxed := tl.(*sandboxWebFetchTool); sandboxed {
				t.Fatalf("%s WebFetch wrongly sandboxed", mode)
			}
		}
	}
	// Bounty keeps non-proxied surfaces hard-blocked without pinned proxy routing.
	got := filterModeDisallowedTools(db.EngagementModeBounty, tools)
	for _, denied := range []string{"web_search", "mcp__browser__navigate", "playwright_click", "browser_eval"} {
		if findTool(got, denied) != nil {
			t.Fatalf("bounty exposed non-proxied tool %s", denied)
		}
	}
	// Redteam chat keeps web_search enabled (not filtered like bounty).
	oldAugment, oldResolve, oldPrompt, oldMode := ToolAugment, ToolResolve, PromptOverride, PromptModeOverride
	t.Cleanup(func() {
		ToolAugment, ToolResolve, PromptOverride, PromptModeOverride = oldAugment, oldResolve, oldPrompt, oldMode
	})
	ToolAugment = nil
	ToolResolve = nil
	PromptOverride = func(string) (string, bool) { return "", false }
	PromptModeOverride = func(string, string) (string, bool) { return "", false }
	prov := &captureToolsProvider{}
	ca := NewChatAgent(prov, "test", t.TempDir(), nil, 10000)
	ca.SetWebSearch(WebSearchOpts{Enabled: true, Backend: "ddgs"})
	rtCtx := WithRunInfo(context.Background(), RunInfo{EngagementMode: db.EngagementModeRedteam})
	if _, err := ca.Chat(rtCtx, "reporter", "s-redteam", "hi", 1, 5*1e9, true, nil); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, name := range prov.lastTools {
		if name == "web_search" {
			found = true
		}
	}
	if !found {
		t.Fatalf("redteam chat should keep web_search: %v", prov.lastTools)
	}
}

func TestP8CapabilityFeatureOverridesRuntimeToolsAndSearch(t *testing.T) {
	oldFeature := CapabilityFeature
	t.Cleanup(func() { CapabilityFeature = oldFeature })
	CapabilityFeature = func(feature, mode string) bool {
		if mode == db.EngagementModePentest {
			switch feature {
			case CapFeatureWebSearch, CapFeatureMCPTools, CapFeatureNonProxyTools,
				CapFeatureInteractiveShell, CapFeatureBackgroundTasks:
				return false
			}
		}
		return true
	}
	names := []string{
		"Bash", "report_finding", "web_search", "mcp__browser__navigate",
		"browser_eval", "playwright_click", "shell_open", "shell_send",
	}
	tools := make([]actool.CoreTool, 0, len(names))
	for _, n := range names {
		tools = append(tools, staticTestTool(n))
	}
	got := filterModeDisallowedTools(db.EngagementModePentest, tools)
	if len(got) != 2 || findTool(got, "Bash") == nil || findTool(got, "report_finding") == nil {
		t.Fatalf("pentest override false did not filter feature tools: %v", toolNames(got))
	}
	for _, kept := range []string{"web_search", "mcp__browser__navigate", "playwright_click", "shell_open"} {
		if findTool(got, kept) != nil {
			t.Fatalf("disabled feature tool %s still exposed", kept)
		}
	}
	if !WebSearchDisabled(db.EngagementModePentest) || !BackgroundTasksDisabled(db.EngagementModePentest) {
		t.Fatal("pentest override false did not disable web search/background tasks")
	}
	if WebSearchDisabled(db.EngagementModeRedteam) || BackgroundTasksDisabled(db.EngagementModeRedteam) {
		t.Fatal("redteam features should stay enabled")
	}
	// Deferred/global MCP names are filtered using the same capability rules.
	if filtered := filterCapabilityDisabledNames(db.EngagementModePentest, []string{"mcp__browser__navigate", "Skill", "web_search"}); len(filtered) != 1 || filtered[0] != "Skill" {
		t.Fatalf("deferred names filter wrong: %v", filtered)
	}
	if filtered := filterCapabilityDisabledNames(db.EngagementModeRedteam, []string{"mcp__browser__navigate", "Skill"}); len(filtered) != 2 {
		t.Fatalf("redteam deferred names should remain: %v", filtered)
	}
	// Bounty hard block stays regardless of the hook returning true.
	CapabilityFeature = func(string, string) bool { return true }
	if got := filterModeDisallowedTools(db.EngagementModeBounty, tools); findTool(got, "web_search") != nil ||
		findTool(got, "mcp__browser__navigate") != nil || findTool(got, "playwright_click") != nil {
		t.Fatalf("bounty hard block bypassed via feature hook: %v", toolNames(got))
	}
	// Agent chat removes web_search/MCP when the pentest override is false.
	CapabilityFeature = func(feature, mode string) bool {
		return !(mode == db.EngagementModePentest && (feature == CapFeatureWebSearch || feature == CapFeatureMCPTools))
	}
	oldAugment, oldResolve, oldPrompt, oldMode := ToolAugment, ToolResolve, PromptOverride, PromptModeOverride
	t.Cleanup(func() {
		ToolAugment, ToolResolve, PromptOverride, PromptModeOverride = oldAugment, oldResolve, oldPrompt, oldMode
	})
	ToolAugment = nil
	ToolResolve = nil
	PromptOverride = func(string) (string, bool) { return "", false }
	PromptModeOverride = func(string, string) (string, bool) { return "", false }
	prov := &captureToolsProvider{}
	ca := NewChatAgent(prov, "test", t.TempDir(), nil, 10000)
	ca.SetWebSearch(WebSearchOpts{Enabled: true, Backend: "ddgs"})
	ctx := WithRunInfo(context.Background(), RunInfo{EngagementMode: db.EngagementModePentest})
	if _, err := ca.Chat(ctx, "reporter", "s-disabled", "hi", 1, 5*1e9, true, nil); err != nil {
		t.Fatal(err)
	}
	for _, name := range prov.lastTools {
		if name == "web_search" || name == "mcp__browser__navigate" {
			t.Fatalf("pentest override false exposed %s: %v", name, prov.lastTools)
		}
	}
	// Default (nil hook) keeps legacy behavior for pentest.
	CapabilityFeature = nil
	if WebSearchDisabled(db.EngagementModePentest) || BackgroundTasksDisabled(db.EngagementModePentest) {
		t.Fatal("nil hook must preserve legacy non-bounty defaults")
	}
}
