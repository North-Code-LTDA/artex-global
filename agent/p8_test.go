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
		if !RequiresSandbox(mode) {
			t.Fatalf("%s mode must use the P11 rootless sandbox", mode)
		}
		base := append(append(actool.DefaultTools(), actool.ShellSessionTools()...), staticTestTool("WebFetch"))
		prepared := prepareBaseToolsForMode(mode, base)
		for _, want := range []string{"Bash", "WebFetch"} {
			tl := findTool(prepared, want)
			if tl == nil {
				t.Fatalf("%s mode dropped %s", mode, want)
			}
			if _, sandboxed := tl.(*sandboxBashTool); sandboxed && want == "Bash" {
				continue
			}
			if _, sandboxed := tl.(*sandboxWebFetchTool); sandboxed && want == "WebFetch" {
				continue
			}
			t.Fatalf("%s %s is not sandboxed (%T)", mode, want, tl)
		}
		for _, dropped := range []string{"shell_open", "shell_send", "shell_read", "shell_close", "shell_list"} {
			if findTool(prepared, dropped) != nil {
				t.Fatalf("%s exposed unconfined shell tool %s", mode, dropped)
			}
		}
	}
	// P11: bounty exposes MCP/browser/web_search via sandbox/proxy routing when
	// the capability profile allows them (no artificial hard block).
	got := filterModeDisallowedTools(db.EngagementModeBounty, tools)
	for _, allowed := range []string{"web_search", "mcp__browser__navigate", "playwright_click", "browser_eval"} {
		if findTool(got, allowed) == nil {
			t.Fatalf("P11 bounty dropped capability tool %s", allowed)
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
	if WebSearchDisabled(db.EngagementModeRedteam) {
		t.Fatal("redteam web_search should stay enabled")
	}
	if !BackgroundTasksDisabled(db.EngagementModeRedteam) {
		t.Fatal("P11 background tasks are disabled in the rootless sandbox")
	}
	// Deferred/global MCP names are filtered using the same capability rules.
	if filtered := filterCapabilityDisabledNames(db.EngagementModePentest, []string{"mcp__browser__navigate", "Skill", "web_search"}); len(filtered) != 1 || filtered[0] != "Skill" {
		t.Fatalf("deferred names filter wrong: %v", filtered)
	}
	if filtered := filterCapabilityDisabledNames(db.EngagementModeRedteam, []string{"mcp__browser__navigate", "Skill"}); len(filtered) != 2 {
		t.Fatalf("redteam deferred names should remain: %v", filtered)
	}
	// Bounty uses the same capability hook (all enabled when hook returns true).
	CapabilityFeature = func(string, string) bool { return true }
	if got := filterModeDisallowedTools(db.EngagementModeBounty, tools); findTool(got, "web_search") == nil ||
		findTool(got, "mcp__browser__navigate") == nil || findTool(got, "playwright_click") == nil {
		t.Fatalf("bounty capability hook did not enable tools: %v", toolNames(got))
	}
	// Hook false for bounty removes the capability-gated tools.
	CapabilityFeature = func(feature, mode string) bool { return mode != db.EngagementModeBounty }
	if got := filterModeDisallowedTools(db.EngagementModeBounty, tools); findTool(got, "web_search") != nil ||
		findTool(got, "mcp__browser__navigate") != nil || findTool(got, "playwright_click") != nil {
		t.Fatalf("bounty capability override bypassed: %v", toolNames(got))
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
	// Default (nil hook): web_search stays enabled; background tasks are
	// disabled because P11 runs every mode in the rootless sandbox.
	CapabilityFeature = nil
	if WebSearchDisabled(db.EngagementModePentest) || !BackgroundTasksDisabled(db.EngagementModePentest) {
		t.Fatal("nil hook defaults wrong (web_search enabled, background disabled in sandbox)")
	}
}
