package agent

import (
	"context"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

func TestBountyNonProxyToolsDisabledByDefault(t *testing.T) {
	oldAllow, oldAugment, oldResolve := BountyAllowNonProxyTools, ToolAugment, ToolResolve
	t.Cleanup(func() { BountyAllowNonProxyTools, ToolAugment, ToolResolve = oldAllow, oldAugment, oldResolve })

	BountyAllowNonProxyTools = nil // default: non-proxied network tools hidden in bounty
	names := []string{"Bash", "WebFetch", "web_search", "mcp__browser__navigate", "playwright_click", "browser_eval", "report_finding"}
	tools := make([]actool.CoreTool, 0, len(names))
	for _, n := range names {
		tools = append(tools, staticTestTool(n))
	}
	got := map[string]bool{}
	for _, tool := range filterModeDisallowedTools(db.EngagementModeBounty, tools) {
		got[tool.Name()] = true
	}
	for _, want := range []string{"Bash", "WebFetch", "report_finding"} {
		if !got[want] {
			t.Fatalf("bounty default dropped proxied/non-network tool %s: %v", want, got)
		}
	}
	for _, deny := range []string{"web_search", "mcp__browser__navigate", "playwright_click", "browser_eval"} {
		if got[deny] {
			t.Fatalf("bounty default exposed non-proxied tool %s: %v", deny, got)
		}
	}
	// Pentest keeps all tools unchanged.
	if len(filterModeDisallowedTools(db.EngagementModePentest, tools)) != len(tools) {
		t.Fatal("pentest mode must not filter non-proxy tools")
	}
	// P4.1/P1.3 hard gate: the legacy diagnostic setting cannot re-enable
	// non-proxied network surfaces in bounty.
	BountyAllowNonProxyTools = func() bool { return true }
	for _, tool := range filterModeDisallowedTools(db.EngagementModeBounty, tools) {
		if isNonProxyNetworkTool(tool.Name()) {
			t.Fatalf("bounty hard gate exposed non-proxy tool %s", tool.Name())
		}
	}

	// AugmentTools must also strip MCP names from deferred/global listings.
	BountyAllowNonProxyTools = nil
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
			t.Fatalf("AugmentTools exposed non-proxy tool %s", tool.Name())
		}
	}
	for _, n := range append(def.Deferred, def.GlobalNames...) {
		if isNonProxyNetworkTool(n) {
			t.Fatalf("AugmentTools advertised non-proxy deferred name %s", n)
		}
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

func TestBountyChatAgentOmitsWebSearchTool(t *testing.T) {
	oldAllow, oldAugment, oldResolve, oldPrompt, oldMode := BountyAllowNonProxyTools, ToolAugment, ToolResolve, PromptOverride, PromptModeOverride
	t.Cleanup(func() {
		BountyAllowNonProxyTools, ToolAugment, ToolResolve, PromptOverride, PromptModeOverride = oldAllow, oldAugment, oldResolve, oldPrompt, oldMode
	})
	BountyAllowNonProxyTools = nil
	ToolAugment = nil
	ToolResolve = nil
	PromptOverride = func(string) (string, bool) { return "", false }
	PromptModeOverride = func(string, string) (string, bool) { return "", false }

	if !bountyNonProxyToolsDisabled(db.EngagementModeBounty) || bountyNonProxyToolsDisabled(db.EngagementModePentest) {
		t.Fatal("bountyNonProxyToolsDisabled mode handling wrong")
	}
	prov := &captureToolsProvider{}
	ca := NewChatAgent(prov, "test", t.TempDir(), nil, 10000)
	ca.SetWebSearch(WebSearchOpts{Enabled: true, Backend: "ddgs"})

	bountyCtx := WithRunInfo(context.Background(), RunInfo{EngagementMode: db.EngagementModeBounty})
	if _, err := ca.Chat(bountyCtx, "reporter", "s-bounty", "hi", 1, 5*time.Second, true, nil); err != nil {
		t.Fatal(err)
	}
	for _, name := range prov.lastTools {
		if name == "web_search" || strings.HasPrefix(name, "mcp__") {
			t.Fatalf("bounty run exposed non-proxy tool %q in %v", name, prov.lastTools)
		}
	}

	pentestCtx := WithRunInfo(context.Background(), RunInfo{EngagementMode: db.EngagementModePentest})
	if _, err := ca.Chat(pentestCtx, "reporter", "s-pentest", "hi", 1, 5*time.Second, true, nil); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, name := range prov.lastTools {
		if name == "web_search" {
			found = true
		}
	}
	if !found {
		t.Fatalf("pentest run should keep web_search: %v", prov.lastTools)
	}
}
