package guard

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/norma/hook"
)

func TestEgressCheckBlocksAndAudits(t *testing.T) {
	g := New()
	g.SetEgressCheck(func(_ context.Context, tool string, _ json.RawMessage) (bool, string, func()) {
		if tool == "Bash" {
			return false, "egress: blocked by test policy", nil
		}
		return true, "", func() {}
	})
	res := g.preToolUse(context.Background(), hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":"curl https://evil.test"}`)})
	if res.Decision != "block" {
		t.Fatalf("expected block, got %+v", res)
	}
	if res.Message == "" || !contains(res.Message, "egress: blocked by test policy") {
		t.Fatalf("block message missing reason: %q", res.Message)
	}
	audit := g.Audit()
	if len(audit) == 0 || audit[len(audit)-1].Action != "block" {
		t.Fatalf("block not audited: %+v", audit)
	}
	res = g.preToolUse(context.Background(), hook.Event{ToolName: "WebFetch", Input: json.RawMessage(`{"url":"https://ok.test"}`)})
	if res.Decision == "block" {
		t.Fatalf("allowed call blocked: %+v", res)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
