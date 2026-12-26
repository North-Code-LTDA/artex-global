package agent

import (
	"context"
	"iter"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

func TestBountyNonProxyToolsCapabilityDriven(t *testing.T) {
	oldAllow, oldAugment, oldResolve, oldFeature := BountyAllowNonProxyTools, ToolAugment, ToolResolve, CapabilityFeature
	t.Cleanup(func() {
		BountyAllowNonProxyTools, ToolAugment, ToolResolve, CapabilityFeature = oldAllow, oldAugment, oldResolve, oldFeature
	})
	CapabilityFeature = nil // default-enabled when no server hook is installed
	BountyAllowNonProxyTools = nil
	names := []string{"Bash", "WebFetch", "web_search", "mcp__browser__navigate", "playwright_click", "browser_eval", "report_finding"}
	tools := make([]actool.CoreTool, 0, len(names))
	for _, n := range names {
		tools = append(tools, staticTestTool(n))
	}
	got := map[string]bool{}
	for _, tool := range filterModeDisallowedTools(db.EngagementModeBounty, tools) {
		got[tool.Name()] = true
	}
	for _, want := range names {
		if !got[want] {
			t.Fatalf("P11 bounty default dropped capability tool %s: %v", want, got)
		}
	}
	// Pentest keeps all tools unchanged.
	if len(filterModeDisallowedTools(db.EngagementModePentest, tools)) != len(tools) {
		t.Fatal("pentest mode must not filter capability tools")
	}
	// Capability overrides gate web_search/MCP/browser in bounty (no hard block).
	CapabilityFeature = func(feature, mode string) bool { return mode != db.EngagementModeBounty }
	for _, tool := range filterModeDisallowedTools(db.EngagementModeBounty, tools) {
		if isNonProxyNetworkTool(tool.Name()) {
			t.Fatalf("bounty override=false exposed capability tool %s", tool.Name())
		}
	}
	// deferred/global names are filtered with the same capability rules.
	ToolAugment = func(context.Context, string) ([]actool.CoreTool, DeferredInfo, func()) {
		return []actool.CoreTool{staticTestTool("mcp__browser__navigate"), staticTestTool("mcp__other__read")}, DeferredInfo{
			Deferred:    []string{"mcp__browser__navigate", "mcp__other__read"},
			GlobalNames: []string{"mcp__browser__navigate", "mcp__other__read"},
		}, nil
	}
	ToolResolve = func(_ context.Context, _ string, in []actool.CoreTool) []actool.CoreTool { return in }
	ctx := WithRunInfo(context.Background(), RunInfo{EngagementMode: db.EngagementModeBounty})
	out, def, cleanup := AugmentTools(ctx, "worker", []actool.CoreTool{staticTestTool("Bash")})
	if cleanup != nil {
		cleanup()
	}
	for _, tool := range out {
		if isNonProxyNetworkTool(tool.Name()) {
			t.Fatalf("AugmentTools exposed capped tool %s", tool.Name())
		}
	}
	for _, n := range append(def.Deferred, def.GlobalNames...) {
		if isNonProxyNetworkTool(n) {
			t.Fatalf("AugmentTools advertised capped deferred name %s", n)
		}
	}
	// With capability enabled (default hook) AugmentTools keeps MCP names.
	CapabilityFeature = nil
	out, def, cleanup = AugmentTools(ctx, "worker", []actool.CoreTool{staticTestTool("Bash")})
	if cleanup != nil {
		cleanup()
	}
	found := false
	for _, tool := range out {
		if tool.Name() == "mcp__other__read" {
			found = true
		}
	}
	if !found || len(def.Deferred) == 0 {
		t.Fatalf("AugmentTools dropped enabled MCP names: out=%v def=%+v", toolNames(out), def)
	}
	// Verify the filter helper leaves structural names intact.
	if got := filterNonProxyNames([]string{"Bash", "mcp__x", "web_search"}); len(got) != 1 || got[0] != "Bash" {
		t.Fatalf("filterNonProxyNames=%v", got)
	}
}

type captureToolsProvider struct {
	lastTools []string
}

func (p *captureToolsProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.lastTools = p.lastTools[:0]
	for _, td := range req.Tools {
		p.lastTools = append(p.lastTools, td.Name)
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "ok"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}
}

func (p *captureToolsProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.lastTools = p.lastTools[:0]
	for _, td := range req.Tools {
		p.lastTools = append(p.lastTools, td.Name)
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("ok")}}, "end_turn", llm.Usage{}, nil
}

func TestBountyChatAgentUsesCapabilityGatedWebSearch(t *testing.T) {
	oldAllow, oldAugment, oldResolve, oldPrompt, oldMode, oldFeature := BountyAllowNonProxyTools, ToolAugment, ToolResolve, PromptOverride, PromptModeOverride, CapabilityFeature
	t.Cleanup(func() {
		BountyAllowNonProxyTools, ToolAugment, ToolResolve, PromptOverride, PromptModeOverride, CapabilityFeature = oldAllow, oldAugment, oldResolve, oldPrompt, oldMode, oldFeature
	})
	BountyAllowNonProxyTools = nil
	ToolAugment = nil
	ToolResolve = nil
	PromptOverride = func(string) (string, bool) { return "", false }
	PromptModeOverride = func(string, string) (string, bool) { return "", false }
	CapabilityFeature = nil
	if bountyNonProxyToolsDisabled(db.EngagementModeBounty) || bountyNonProxyToolsDisabled(db.EngagementModePentest) {
		t.Fatal("bountyNonProxyToolsDisabled legacy helper should be false in P11")
	}
	prov := &captureToolsProvider{}
	ca := NewChatAgent(prov, "test", t.TempDir(), nil, 10000)
	ca.SetWebSearch(WebSearchOpts{Enabled: true, Backend: "ddgs"})

	bountyCtx := WithRunInfo(context.Background(), RunInfo{EngagementMode: db.EngagementModeBounty})
	if _, err := ca.Chat(bountyCtx, "reporter", "s-bounty", "hi", 1, 5*time.Second, true, nil); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, name := range prov.lastTools {
		if name == "web_search" {
			found = true
		}
	}
	if !found {
		t.Fatalf("bounty chat should expose web_search when capability allows: %v", prov.lastTools)
	}
	// Capability override (server hook false for bounty web_search) hides it.
	CapabilityFeature = func(feature, mode string) bool {
		return !(mode == db.EngagementModeBounty && feature == CapFeatureWebSearch)
	}
	if _, err := ca.Chat(bountyCtx, "reporter", "s-bounty2", "hi", 1, 5*time.Second, true, nil); err != nil {
		t.Fatal(err)
	}
	for _, name := range prov.lastTools {
		if name == "web_search" {
			t.Fatalf("bounty chat exposed capability-disabled web_search: %v", prov.lastTools)
		}
	}

	pentestCtx := WithRunInfo(context.Background(), RunInfo{EngagementMode: db.EngagementModePentest})
	CapabilityFeature = nil
	if _, err := ca.Chat(pentestCtx, "reporter", "s-pentest", "hi", 1, 5*time.Second, true, nil); err != nil {
		t.Fatal(err)
	}
	found = false
	for _, name := range prov.lastTools {
		if name == "web_search" {
			found = true
		}
	}
	if !found {
		t.Fatalf("pentest run should keep web_search: %v", prov.lastTools)
	}
}
