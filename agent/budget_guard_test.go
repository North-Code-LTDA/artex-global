package agent

import (
	"context"
	"errors"
	"iter"
	"math"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type fakeBudgetStore struct {
	mu           sync.Mutex
	pricing      db.BudgetPricing
	nextID       int64
	reserveErr   error
	newlyExh     []string
	reserved     []fakeReserveCall
	settled      []fakeSettleCall
	released     []int64
	reserveCtxOK bool
	cleanupCtxOK bool
}

type fakeReserveCall struct {
	taskID    int64
	agentName string
	tokens    int64
	cost      float64
	resID     int64
}

type fakeSettleCall struct {
	resID        int64
	actualTokens int64
	actualCost   float64
}

func (s *fakeBudgetStore) GetTaskBudgetPricing(_ context.Context, _ int64) (db.BudgetPricing, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pricing, nil
}

func (s *fakeBudgetStore) ReserveLLMBudget(ctx context.Context, taskID int64, agentName string, reservedTokens int64, reservedCost float64) (*db.BudgetReservation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reserveCtxOK = ctx.Err() == nil
	if s.reserveErr != nil {
		return nil, s.reserveErr
	}
	s.nextID++
	id := s.nextID
	s.reserved = append(s.reserved, fakeReserveCall{
		taskID: taskID, agentName: agentName, tokens: reservedTokens, cost: reservedCost, resID: id,
	})
	return &db.BudgetReservation{
		ID:             id,
		CampaignID:     99,
		TaskID:         taskID,
		Agent:          agentName,
		ReservedTokens: reservedTokens,
		ReservedCost:   reservedCost,
		Pricing:        s.pricing,
		Status:         db.BudgetReservationStatusReserved,
	}, nil
}

func (s *fakeBudgetStore) SettleLLMBudget(ctx context.Context, reservationID int64, actualTokens int64, actualCost float64) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupCtxOK = ctx.Err() == nil
	s.settled = append(s.settled, fakeSettleCall{
		resID: reservationID, actualTokens: actualTokens, actualCost: actualCost,
	})
	return append([]string(nil), s.newlyExh...), nil
}

func (s *fakeBudgetStore) ReleaseLLMBudget(ctx context.Context, reservationID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupCtxOK = ctx.Err() == nil
	s.released = append(s.released, reservationID)
	return nil
}

type fakeGuardLLMProvider struct {
	mu            sync.Mutex
	completeCalls int
	streamCalls   int
	completeFn    func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error)
	streamFn      func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error]
}

func (p *fakeGuardLLMProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.mu.Lock()
	p.completeCalls++
	fn := p.completeFn
	p.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockText, Text: "ok"}}},
		"end_turn", llm.Usage{InputTokens: 100, OutputTokens: 50}, nil
}

func (p *fakeGuardLLMProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.mu.Lock()
	p.streamCalls++
	fn := p.streamFn
	p.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 120, CacheReadTokens: 40}}, nil)
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "hello "}, nil)
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "world"}, nil)
		// Echoed input_tokens/cache_read_tokens like Anthropic must NOT double-count via MergeEcho.
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn", Usage: llm.Usage{InputTokens: 120, CacheReadTokens: 40, OutputTokens: 30}}, nil)
	}
}

func TestEstimateRequestBudgetConservativeUpperBound(t *testing.T) {
	t.Parallel()

	sysText := "System prompt with UTF-8 中文和🚀 emoji"
	userText := "Analyze target https://app.example.com/api/v1/items?id=42"
	toolDesc := "Execute shell command for recon"
	req := llm.CompletionRequest{
		System:   []string{sysText},
		Messages: []llm.Message{llm.UserText(userText)},
		Tools: []llm.ToolSchema{{
			Name:        "Bash",
			Description: toolDesc,
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{"command": map[string]any{"type": "string"}}},
		}},
		MaxTokens: 2048,
	}
	pricing := db.BudgetPricing{
		InputUSDPerMillion:      3.0,
		OutputUSDPerMillion:     15.0,
		CacheReadUSDPerMillion:  0.3,
		CacheWriteUSDPerMillion: 3.75, // highest input-side rate!
	}

	est := EstimateRequestBudget(req, 4096, pricing)
	rawUTF8Min := int64(len(sysText) + len(userText) + len(toolDesc))
	if est.InputTokens < rawUTF8Min {
		t.Fatalf("InputTokens (%d) underestimated UTF-8 byte length (%d)", est.InputTokens, rawUTF8Min)
	}
	if est.OutputTokens != 2048 {
		t.Fatalf("OutputTokens = %d, want req.MaxTokens 2048", est.OutputTokens)
	}
	if est.TotalTokens != est.InputTokens+est.OutputTokens {
		t.Fatalf("TotalTokens = %d, want %d", est.TotalTokens, est.InputTokens+est.OutputTokens)
	}
	wantCost := (float64(est.InputTokens)*3.75 + float64(2048)*15.0) / 1_000_000.0
	if math.Abs(est.CostUSD-wantCost) > 1e-12 {
		t.Fatalf("CostUSD = %.12f, want %.12f (must use max input/cache rate)", est.CostUSD, wantCost)
	}

	// Fallback order for output cap: req.MaxTokens (0) -> defaultMaxTokens (1024) -> DefaultBudgetGuardMaxOutputTokens (8192).
	req.MaxTokens = 0
	estProfile := EstimateRequestBudget(req, 1024, pricing)
	if estProfile.OutputTokens != 1024 {
		t.Fatalf("expected profile default max_tokens=1024, got %d", estProfile.OutputTokens)
	}
	estDefault := EstimateRequestBudget(req, 0, pricing)
	if estDefault.OutputTokens != DefaultBudgetGuardMaxOutputTokens {
		t.Fatalf("expected safe default max_tokens=%d, got %d", DefaultBudgetGuardMaxOutputTokens, estDefault.OutputTokens)
	}
}

func TestBudgetGuardProviderCompleteAndStreamPreserveUsageAndSettle(t *testing.T) {
	t.Parallel()

	pricing := db.BudgetPricing{
		InputUSDPerMillion:      2.0,
		OutputUSDPerMillion:     10.0,
		CacheReadUSDPerMillion:  0.5,
		CacheWriteUSDPerMillion: 2.5,
	}
	store := &fakeBudgetStore{pricing: pricing}
	inner := &fakeGuardLLMProvider{
		completeFn: func(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockText, Text: "complete-ok"}}},
				"end_turn",
				llm.Usage{InputTokens: 200, OutputTokens: 80, CacheReadTokens: 50, CacheWriteTokens: 20},
				nil
		},
	}

	guard := NewBudgetGuardProvider(inner, BudgetGuardConfig{
		TaskID:           77,
		AgentName:        "worker",
		Store:            store,
		DefaultMaxTokens: func() int { return 512 },
	})

	req := llm.CompletionRequest{
		System:   []string{"sys"},
		Messages: []llm.Message{llm.UserText("probe target")},
	}

	// 1. Complete reserves upper bound and settles actual usage/cost.
	msg, sr, usage, err := guard.Complete(context.Background(), req)
	if err != nil {
		t.Fatalf("Complete error: %v", err)
	}
	if msg.Text() != "complete-ok" || sr != "end_turn" || usage.InputTokens != 200 || usage.OutputTokens != 80 {
		t.Fatalf("Complete altered response: msg=%q sr=%q usage=%+v", msg.Text(), sr, usage)
	}
	if len(store.reserved) != 1 || len(store.settled) != 1 || len(store.released) != 0 {
		t.Fatalf("Complete calls: reserved=%d settled=%d released=%d", len(store.reserved), len(store.settled), len(store.released))
	}
	if store.settled[0].actualTokens != 350 {
		t.Fatalf("settled actualTokens = %d, want 350", store.settled[0].actualTokens)
	}
	wantCost := db.ComputeCostUSD(pricing, 200, 80, 50, 20)
	if math.Abs(store.settled[0].actualCost-wantCost) > 1e-12 {
		t.Fatalf("settled actualCost = %.12f, want %.12f", store.settled[0].actualCost, wantCost)
	}

	// 2. Stream preserves all events, merges echoed Anthropic input tokens cleanly, and settles.
	var text strings.Builder
	var stopReason string
	var acc = llm.NewAccumulator()
	for ev, sErr := range guard.Stream(context.Background(), req) {
		if sErr != nil {
			t.Fatalf("Stream error: %v", sErr)
		}
		acc.Add(ev)
		if ev.Type == llm.SETextDelta {
			text.WriteString(ev.Text)
		}
		if ev.StopReason != "" {
			stopReason = ev.StopReason
		}
	}
	if text.String() != "hello world" || stopReason != "end_turn" {
		t.Fatalf("Stream altered output: text=%q sr=%q", text.String(), stopReason)
	}
	if len(store.reserved) != 2 || len(store.settled) != 2 || len(store.released) != 0 {
		t.Fatalf("Stream calls: reserved=%d settled=%d released=%d", len(store.reserved), len(store.settled), len(store.released))
	}
	// Stream usage: input=120, cache_read=40, output=30 -> 190 total (NOT 120+120+40+40+30!).
	if store.settled[1].actualTokens != 190 {
		t.Fatalf("stream settled actualTokens = %d, want 190 (MergeEcho)", store.settled[1].actualTokens)
	}
	wantStreamCost := db.ComputeCostUSD(pricing, 120, 30, 40, 0)
	if math.Abs(store.settled[1].actualCost-wantStreamCost) > 1e-12 {
		t.Fatalf("stream settled actualCost = %.12f, want %.12f", store.settled[1].actualCost, wantStreamCost)
	}
}

func TestBudgetGuardDeniedNeverCallsProviderAndFiresCallback(t *testing.T) {
	t.Parallel()

	deniedErr := &db.ErrBudgetExceeded{
		Scope:      db.BudgetScopeCampaign,
		Reason:     db.StopReasonCampaignBudgetTokensExhausted,
		CampaignID: 5,
		TaskID:     11,
		Detail:     "pool empty",
	}
	store := &fakeBudgetStore{reserveErr: deniedErr}
	inner := &fakeGuardLLMProvider{}
	var callbackErrs []*db.ErrBudgetExceeded
	guard := NewBudgetGuardProvider(inner, BudgetGuardConfig{
		TaskID:    11,
		AgentName: "planner",
		Store:     store,
		OnBudgetExhausted: func(_ context.Context, be *db.ErrBudgetExceeded) {
			callbackErrs = append(callbackErrs, be)
		},
	})

	req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("plan")}}

	// Complete denied.
	_, _, _, err := guard.Complete(context.Background(), req)
	var be *db.ErrBudgetExceeded
	if !errors.As(err, &be) || be.Scope != db.BudgetScopeCampaign || be.Reason != db.StopReasonCampaignBudgetTokensExhausted {
		t.Fatalf("Complete expected typed ErrBudgetExceeded, got %v", err)
	}
	if inner.completeCalls != 0 {
		t.Fatalf("inner.Complete was called %d times despite denied reservation", inner.completeCalls)
	}

	// Stream denied.
	var streamErr error
	for _, sErr := range guard.Stream(context.Background(), req) {
		streamErr = sErr
	}
	if !errors.As(streamErr, &be) || be.Reason != db.StopReasonCampaignBudgetTokensExhausted {
		t.Fatalf("Stream expected typed ErrBudgetExceeded, got %v", streamErr)
	}
	if inner.streamCalls != 0 {
		t.Fatalf("inner.Stream was called %d times despite denied reservation", inner.streamCalls)
	}
	if len(callbackErrs) != 2 {
		t.Fatalf("expected 2 OnBudgetExhausted callbacks, got %d", len(callbackErrs))
	}
}

func TestBudgetGuardReleaseOnErrorAndCancelAndSettleExhaustionCallback(t *testing.T) {
	t.Parallel()

	// 1. Provider error before response releases reservation (Complete & Stream).
	store := &fakeBudgetStore{pricing: db.BudgetPricing{InputUSDPerMillion: 1.0}}
	providerErr := errors.New("upstream 502 bad gateway")
	inner := &fakeGuardLLMProvider{
		completeFn: func(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
			return llm.Message{}, "", llm.Usage{}, providerErr
		},
		streamFn: func(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			return func(yield func(llm.StreamEvent, error) bool) {
				yield(llm.StreamEvent{}, providerErr)
			}
		},
	}
	guard := NewBudgetGuardProvider(inner, BudgetGuardConfig{TaskID: 21, AgentName: "worker", Store: store})
	req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("test")}}

	if _, _, _, err := guard.Complete(context.Background(), req); !errors.Is(err, providerErr) {
		t.Fatalf("Complete err = %v, want providerErr", err)
	}
	for _, err := range guard.Stream(context.Background(), req) {
		if !errors.Is(err, providerErr) {
			t.Fatalf("Stream err = %v, want providerErr", err)
		}
	}
	if len(store.released) != 2 || len(store.settled) != 0 {
		t.Fatalf("expected 2 releases and 0 settles on pre-response error, got released=%d settled=%d", len(store.released), len(store.settled))
	}

	// 2. Cancellation during in-flight call still releases with a LIVE cleanup context!
	ctx, cancel := context.WithCancel(context.Background())
	innerCancel := &fakeGuardLLMProvider{
		completeFn: func(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
			cancel()
			return llm.Message{}, "", llm.Usage{}, context.Canceled
		},
	}
	storeCancel := &fakeBudgetStore{}
	guardCancel := NewBudgetGuardProvider(innerCancel, BudgetGuardConfig{TaskID: 22, AgentName: "worker", Store: storeCancel})
	if _, _, _, err := guardCancel.Complete(ctx, req); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if len(storeCancel.released) != 1 || !storeCancel.cleanupCtxOK {
		t.Fatalf("expected release with live cleanup ctx on cancel: released=%d cleanupCtxOK=%v", len(storeCancel.released), storeCancel.cleanupCtxOK)
	}

	// 3. Settle returning newlyExhausted triggers OnBudgetExhausted while preserving response.
	storeExh := &fakeBudgetStore{
		pricing:  db.BudgetPricing{InputUSDPerMillion: 5.0, OutputUSDPerMillion: 10.0},
		newlyExh: []string{db.StopReasonBudgetCostExhausted},
	}
	var gotExh *db.ErrBudgetExceeded
	guardExh := NewBudgetGuardProvider(&fakeGuardLLMProvider{}, BudgetGuardConfig{
		TaskID:    23,
		AgentName: "worker",
		Store:     storeExh,
		OnBudgetExhausted: func(_ context.Context, be *db.ErrBudgetExceeded) {
			gotExh = be
		},
	})
	msg, _, _, err := guardExh.Complete(context.Background(), req)
	if err != nil || msg.Text() != "ok" {
		t.Fatalf("expected completed response preserved on settle exhaustion: msg=%q err=%v", msg.Text(), err)
	}
	if gotExh == nil || gotExh.Scope != db.BudgetScopeTask || gotExh.Reason != db.StopReasonBudgetCostExhausted {
		t.Fatalf("expected OnBudgetExhausted callback on newlyExhausted, got %+v", gotExh)
	}

	// 4. Pentest / non-task helper: WithBudgetGuard returns inner untouched when store=nil or taskID=0.
	plain := &fakeGuardLLMProvider{}
	if wrapped := WithBudgetGuard(plain, BudgetGuardConfig{TaskID: 0, Store: store}); wrapped != plain {
		t.Fatal("WithBudgetGuard with taskID=0 must return inner provider untouched")
	}
	if wrapped := WithBudgetGuard(plain, BudgetGuardConfig{TaskID: 5, Store: nil}); wrapped != plain {
		t.Fatal("WithBudgetGuard with nil store must return inner provider untouched")
	}
}
