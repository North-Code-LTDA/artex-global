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
