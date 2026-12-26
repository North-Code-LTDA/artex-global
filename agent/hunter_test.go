package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type hunterCaptureProvider struct {
	mu        sync.Mutex
	system    []string
	toolNames []string
	lastReq   llm.CompletionRequest
	callCount int
}

func (p *hunterCaptureProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.mu.Lock()
	p.system = append([]string(nil), req.System...)
	p.lastReq = req
	p.toolNames = p.toolNames[:0]
	for _, td := range req.Tools {
		p.toolNames = append(p.toolNames, td.Name)
	}
	p.callCount++
	p.mu.Unlock()
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "ok done"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}
}

func (p *hunterCaptureProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func TestDeepDivePolicyBounds(t *testing.T) {
	off := DefaultDeepDivePolicy(false)
	if off.Enabled {
		t.Fatal("default policy must be disabled")
	}
	p := DefaultDeepDivePolicy(true)
	if p.EffectiveTurns(20) != 40 {
		t.Fatalf("turns base 20 should double: %d", p.EffectiveTurns(20))
	}
	if p.EffectiveTurns(30) != 60 {
		t.Fatalf("turns base 30 should double to 60: %d", p.EffectiveTurns(30))
	}
	if p.EffectiveTurns(100) != defaultDeepDiveMaxTurns {
		t.Fatalf("turns base 100 should cap at default max %d: %d", defaultDeepDiveMaxTurns, p.EffectiveTurns(100))
	}
	if p.EffectiveTurns(0) != defaultDeepDiveMaxTurns {
		t.Fatalf("unlimited base should become bounded cap: %d", p.EffectiveTurns(0))
	}
	if p.EffectiveTurns(500) != 500 {
		t.Fatalf("deep dive must never shrink an already larger budget: %d", p.EffectiveTurns(500))
	}
	hard := DeepDivePolicy{Enabled: true, MaxTurns: 999, MaxDuration: 24 * time.Hour}.Normalized()
	if hard.MaxTurns != hardDeepDiveMaxTurns || hard.MaxDuration != hardDeepDiveMaxDuration {
		t.Fatalf("hard caps not applied: %+v", hard)
	}
	if got := p.EffectiveDuration(5 * time.Minute); got != 10*time.Minute {
		t.Fatalf("duration extension: %v", got)
	}
	if got := p.EffectiveDuration(0); got != defaultDeepDiveMaxDuration {
		t.Fatalf("unlimited duration should be capped: %v", got)
	}
	if got := p.EffectiveDuration(time.Hour); got != time.Hour {
		t.Fatalf("deep dive must never shrink existing duration: %v", got)
	}
}

func TestHunterPromptIncludesPersistedState(t *testing.T) {
	state := &db.HunterState{
		IntentID: 9, Scratchpad: "kept note", Steps: 4,
		Subtodos: []db.HunterTodo{{Content: "sub one", Status: "in_progress"}},
	}
	out := hunterWorkerPrompt(state, DefaultDeepDivePolicy(true), 28, 10*time.Minute)
	for _, want := range []string{"Deep-dive mode", "kept note", "sub one", "28", "hunter_state", "report_finding"} {
		if !strings.Contains(out, want) {
			t.Fatalf("prompt missing %q: %s", want, out)
		}
	}
}

func TestHunterStateToolPersistsSanitizesAndEmitsTrace(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	expID, err := d.CreateExploration("hunter tool test", "goal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	ts := d.Exploration(expID)
	intentID, err := ts.AddIntent(map[string]any{"summary": "hypothesis"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	tsx := NewToolSet(ts, "worker")
	tsx.SetOwnerNode(intentID)
	var emitted []db.Activity
	tsx.SetHunterRuntime(nil, func(a db.Activity) { emitted = append(emitted, a) })
	payload, _ := json.Marshal(map[string]any{
		"scratchpad": "check alice@example.com password=TOPSECRET",
		"todos": []map[string]any{
			{"content": "step one", "status": "completed"},
			{"content": "step two", "status": "in_progress"},
		},
		"add_step":  true,
		"step_note": "confirmed token=TOPSECRET",
	})
	res, err := tsx.hunterStateTool().Call(context.Background(), payload, nil)
	if err != nil {
		t.Fatal(err)
	}
	text := res.Flatten()
	if strings.Contains(text, "TOPSECRET") || strings.Contains(text, "alice@example.com") {
		t.Fatalf("tool result leaked sensitive data: %s", text)
	}
	if len(emitted) != 1 || emitted[0].Kind != "hunter_step" || strings.Contains(emitted[0].Summary, "TOPSECRET") {
		t.Fatalf("expected sanitized hunter_step activity, got %+v", emitted)
	}
	stored, err := ts.GetHunterState(intentID)
	if err != nil || stored == nil || stored.Steps != 1 || len(stored.Subtodos) != 2 {
		t.Fatalf("stored state mismatch: %+v err=%v", stored, err)
	}
	// Read-only call returns persisted state without incrementing steps.
	res, err = tsx.hunterStateTool().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Flatten(), "step two") || len(emitted) != 1 {
		t.Fatalf("read-only state or trace mismatch: %s emitted=%d", res.Flatten(), len(emitted))
	}
}

func TestAddIntentDeepDiveRequiresFlag(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	expID, err := d.CreateExploration("hunter add_intent test", "goal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	ts := d.Exploration(expID)
	tsx := NewToolSet(ts, "planner")
	tsx.SetDeepDiveEnabled(func() bool { return false })
	raw, _ := json.Marshal(map[string]any{"summary": "deep test", "deep_dive": true})
	res, _ := tsx.addIntent().Call(context.Background(), raw, nil)
	if !res.IsError || !strings.Contains(strings.ToLower(res.Flatten()), "deep_dive") {
		t.Fatalf("expected deep_dive flag-off rejection, got IsError=%v text=%s", res.IsError, res.Flatten())
	}
	if fr, _ := ts.Frontier(10); len(fr) != 0 {
		t.Fatalf("rejected intent must not be created: %+v", fr)
	}
	tsx.SetDeepDiveEnabled(func() bool { return true })
	res, err = tsx.addIntent().Call(context.Background(), raw, nil)
	if err != nil || res.IsError || !strings.HasPrefix(res.Flatten(), "intent created:") {
		t.Fatalf("expected success with flag on, got err=%v res=%+v text=%s", err, res, res.Flatten())
	}
	fr, _ := ts.Frontier(10)
	if len(fr) != 1 || !intentDeepDive(fr[0]) {
		t.Fatalf("deep_dive payload not stored: %+v", fr)
	}
}

func TestWorkerDeepDivePromptToolsAndFlagOffBehavior(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	prevResolve, prevAugment := ToolResolve, ToolAugment
	ToolResolve, ToolAugment = nil, nil
	t.Cleanup(func() { ToolResolve, ToolAugment = prevResolve, prevAugment })
	expID, err := d.CreateExploration("hunter worker test", "goal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	ts := d.Exploration(expID)
	intentID, err := ts.AddIntent(map[string]any{"summary": "hypothesis", "deep_dive": true}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	scratch := "PERSISTED_HUNTER_SCRATCHPAD"
	todos := []db.HunterTodo{{Content: "subtask alpha", Status: "pending"}}
	if _, err := ts.SaveHunterState(context.Background(), intentID, &scratch, &todos, true, "seed"); err != nil {
		t.Fatal(err)
	}
	intent, err := ts.GetNode(intentID)
	if err != nil || intent == nil {
		t.Fatalf("get intent: %v", err)
	}

	run := func(enabled bool) (*hunterCaptureProvider, []db.Activity) {
		prov := &hunterCaptureProvider{}
		w := NewWorker(prov, "mock-model", t.TempDir(), nil, 100000, 20)
		w.SetDeepDivePolicy(func() DeepDivePolicy {
			p := DefaultDeepDivePolicy(enabled)
			p.MaxTurns = 30
			p.MaxDuration = time.Minute
			return p
		})
		var emitted []db.Activity
		_, wrote, err := w.Execute(context.Background(), fmt.Sprintf("work-%v", enabled), 0, nil, ts, intent, nil,
			func(a db.Activity) { emitted = append(emitted, a) }, nil, nil)
		if err != nil {
			t.Fatalf("Execute(enabled=%v): %v", enabled, err)
		}
		if wrote.Total() != 0 {
			t.Fatalf("expected no graph writes from mock text provider, got %+v", wrote)
		}
		return prov, emitted
	}

	provOn, _ := run(true)
	sysOn := strings.Join(provOn.system, "\n")
	if !strings.Contains(sysOn, "Deep-dive mode") || !strings.Contains(sysOn, "PERSISTED_HUNTER_SCRATCHPAD") ||
		!strings.Contains(sysOn, "subtask alpha") || !strings.Contains(sysOn, "Hard cap: 30 turns") {
		t.Fatalf("deep-dive system prompt missing state/limits:\n%s", sysOn)
	}
	if !containsString(provOn.toolNames, "hunter_state") {
		t.Fatalf("hunter_state tool missing when enabled: %v", provOn.toolNames)
	}

	provOff, _ := run(false)
	sysOff := strings.Join(provOff.system, "\n")
	if strings.Contains(sysOff, "Deep-dive mode") || containsString(provOff.toolNames, "hunter_state") {
		t.Fatalf("flag off must preserve legacy behavior (no hunter prompt/tool)")
	}
}

func containsString(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func TestRedactWorkerSecretScrubsActivity(t *testing.T) {
	in := db.Activity{Kind: "tool_result", Summary: "token=abc123secret", Detail: "env\nARTEX_TOOL_TOKEN=abc123secret\nmore"}
	out := redactWorkerSecret(in, "abc123secret")
	if strings.Contains(out.Summary, "abc123secret") || strings.Contains(out.Detail, "abc123secret") {
		t.Fatalf("secret persisted in activity: %+v", out)
	}
	if !strings.Contains(out.Summary, "[REDACTED_TOOL_TOKEN]") || !strings.Contains(out.Detail, "[REDACTED_TOOL_TOKEN]") {
		t.Fatalf("placeholder missing: %+v", out)
	}
	if same := redactWorkerSecret(in, ""); same.Detail != in.Detail {
		t.Fatalf("empty secret must be a no-op: %+v", same)
	}
}
