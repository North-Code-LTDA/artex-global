package agent

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"log"
	"math"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// DefaultBudgetGuardMaxOutputTokens is the conservative output-token fallback
// used when neither CompletionRequest.MaxTokens nor the active LLM profile
// specifies an output cap.
const DefaultBudgetGuardMaxOutputTokens = 32768

const budgetCleanupTimeout = 10 * time.Second

// BudgetStore is the transactional persistence contract used by
// BudgetGuardProvider. *db.DB satisfies this interface directly.
type BudgetStore interface {
	GetTaskBudgetPricing(ctx context.Context, taskID int64) (db.BudgetPricing, error)
	ReserveLLMBudget(ctx context.Context, taskID int64, agentName string, reservedTokens int64, reservedCost float64) (*db.BudgetReservation, error)
	SettleLLMBudget(ctx context.Context, reservationID int64, actualTokens int64, actualCost float64) ([]string, error)
	ReleaseLLMBudget(ctx context.Context, reservationID int64) error
}

// BudgetGuardConfig configures a BudgetGuardProvider bound to a single bounty task.
type BudgetGuardConfig struct {
	TaskID            int64
	AgentName         string
	Store             BudgetStore
	DefaultMaxTokens  func() int
	OnBudgetExhausted func(ctx context.Context, err *db.ErrBudgetExceeded)
}

// BudgetEstimate holds the conservative pre-call upper bound reserved against
// the campaign pool and per-task caps before invoking an LLM provider.
type BudgetEstimate struct {
	InputTokens  int64
	OutputTokens int64
	TotalTokens  int64
	CostUSD      float64
}

// EstimateRequestBudget computes a conservative upper bound on tokens and USD
// cost for one LLM CompletionRequest:
//
//   - InputTokens: serialized UTF-8 byte length of the prompt payload (system
//     segments, messages, tool definitions, stop sequences). Because every
//     BPE/SentencePiece token spans at least 1 UTF-8 byte (typically 3-4 bytes
//     in ASCII and 1-3 bytes in CJK/symbols), UTF-8 byte count plus JSON framing
//     is guaranteed never to underestimate input tokens.
//   - OutputTokens: effective output cap — req.MaxTokens when >0, else
//     defaultMaxTokens (profile/provider cap) when >0, else
//     DefaultBudgetGuardMaxOutputTokens (32768).
//   - TotalTokens: InputTokens + OutputTokens.
//   - CostUSD: InputTokens × max(input, cache_read, cache_write rate) +
//     OutputTokens × output rate (USD per 1M tokens from campaign pricing).
func EstimateRequestBudget(req llm.CompletionRequest, defaultMaxTokens int, pricing db.BudgetPricing) BudgetEstimate {
	inputBytes := estimateRequestInputBytes(req)
	outputCap := int64(req.MaxTokens)
	if outputCap <= 0 {
		outputCap = int64(defaultMaxTokens)
	}
	if outputCap <= 0 {
		outputCap = DefaultBudgetGuardMaxOutputTokens
	}

	maxInputRate := nonNegFinite(pricing.InputUSDPerMillion)
	if r := nonNegFinite(pricing.CacheReadUSDPerMillion); r > maxInputRate {
		maxInputRate = r
	}
	if r := nonNegFinite(pricing.CacheWriteUSDPerMillion); r > maxInputRate {
		maxInputRate = r
	}
	outputRate := nonNegFinite(pricing.OutputUSDPerMillion)

	cost := (float64(inputBytes)*maxInputRate + float64(outputCap)*outputRate) / 1_000_000.0
	if cost < 0 || math.IsNaN(cost) || math.IsInf(cost, 0) {
		cost = 0
	}
	return BudgetEstimate{
		InputTokens:  inputBytes,
		OutputTokens: outputCap,
		TotalTokens:  inputBytes + outputCap,
		CostUSD:      cost,
	}
}

func nonNegFinite(v float64) float64 {
	if v <= 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return v
}

func estimateRequestInputBytes(req llm.CompletionRequest) int64 {
	payload := struct {
		System   []string         `json:"system,omitempty"`
		Messages []llm.Message    `json:"messages,omitempty"`
		Tools    []llm.ToolSchema `json:"tools,omitempty"`
		Stop     []string         `json:"stop,omitempty"`
	}{
		System:   req.System,
		Messages: req.Messages,
		Tools:    req.Tools,
		Stop:     req.Stop,
	}
	if raw, err := json.Marshal(payload); err == nil {
		return int64(len(raw))
	}

	// Fallback if a custom tool schema contains an unmarshalable value: sum all
	// UTF-8 byte lengths across system, messages, tools, and stop sequences plus
	// a generous framing buffer so we still never underestimate input tokens.
	var total int64 = 512
	for _, s := range req.System {
		total += int64(len(s)) + 8
	}
	for _, m := range req.Messages {
		total += int64(len(m.Role)) + 16
		total += estimateContentBlocksBytes(m.Content)
	}
	for _, td := range req.Tools {
		total += int64(len(td.Name)) + int64(len(td.Description)) + 32
		if b, err := json.Marshal(td.InputSchema); err == nil {
			total += int64(len(b))
		} else {
			total += 512
		}
	}
	for _, s := range req.Stop {
		total += int64(len(s)) + 4
	}
	return total
}

func estimateContentBlocksBytes(blocks []llm.ContentBlock) int64 {
	var total int64
	for _, bl := range blocks {
		total += int64(len(bl.Type)) + int64(len(bl.Text)) + int64(len(bl.Thinking)) +
			int64(len(bl.ID)) + int64(len(bl.Name)) + int64(len(bl.Input)) +
			int64(len(bl.ToolUseID)) + 16
		if len(bl.Content) > 0 {
			total += estimateContentBlocksBytes(bl.Content)
		}
	}
	return total
}

func usageTotalTokens(u llm.Usage) int64 {
	var total int64
	if u.InputTokens > 0 {
		total += int64(u.InputTokens)
	}
	if u.OutputTokens > 0 {
		total += int64(u.OutputTokens)
	}
	if u.CacheReadTokens > 0 {
		total += int64(u.CacheReadTokens)
	}
	if u.CacheWriteTokens > 0 {
		total += int64(u.CacheWriteTokens)
	}
	return total
}

// BudgetGuardProvider wraps an llm.Provider to enforce atomic hard budget
// reservation before every LLM call and real-usage settlement (or release on
// error/cancellation) afterwards.
type BudgetGuardProvider struct {
	inner             llm.Provider
	taskID            int64
	agentName         string
	store             BudgetStore
	defaultMaxTokens  func() int
	onBudgetExhausted func(ctx context.Context, err *db.ErrBudgetExceeded)
}

// NewBudgetGuardProvider wraps inner with atomic budget reservation/settlement.
func NewBudgetGuardProvider(inner llm.Provider, cfg BudgetGuardConfig) *BudgetGuardProvider {
	return &BudgetGuardProvider{
		inner:             inner,
		taskID:            cfg.TaskID,
		agentName:         cfg.AgentName,
		store:             cfg.Store,
		defaultMaxTokens:  cfg.DefaultMaxTokens,
		onBudgetExhausted: cfg.OnBudgetExhausted,
	}
}

// WithBudgetGuard wraps inner with a BudgetGuardProvider when store and taskID
// are valid; otherwise returns inner untouched.
func WithBudgetGuard(inner llm.Provider, cfg BudgetGuardConfig) llm.Provider {
	if inner == nil || cfg.Store == nil || cfg.TaskID <= 0 {
		return inner
	}
	return NewBudgetGuardProvider(inner, cfg)
}

// Inner returns the wrapped provider.
func (g *BudgetGuardProvider) Inner() llm.Provider {
	if g == nil {
		return nil
	}
	return g.inner
}

func (g *BudgetGuardProvider) reserve(ctx context.Context, req llm.CompletionRequest) (*db.BudgetReservation, error) {
	if g == nil || g.inner == nil {
		return nil, errors.New("budget guard has nil inner provider")
	}
	if g.store == nil || g.taskID <= 0 {
		return nil, errors.New("budget guard missing store or task_id")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pricing, err := g.store.GetTaskBudgetPricing(ctx, g.taskID)
	if err != nil {
		return nil, err
	}
	defMax := 0
	if g.defaultMaxTokens != nil {
		defMax = g.defaultMaxTokens()
	}
	est := EstimateRequestBudget(req, defMax, pricing)
	res, err := g.store.ReserveLLMBudget(ctx, g.taskID, g.agentName, est.TotalTokens, est.CostUSD)
	if err != nil {
		var be *db.ErrBudgetExceeded
		if errors.As(err, &be) {
			log.Printf("[budget-guard] reserve-denied task_id=%d campaign_id=%d agent=%s scope=%s reason=%s",
				be.TaskID, be.CampaignID, g.agentName, be.Scope, be.Reason)
			if g.onBudgetExhausted != nil {
				g.onBudgetExhausted(ctx, be)
			}
		}
		return nil, err
	}
	if res != nil {
		log.Printf("[budget-guard] reserve task_id=%d campaign_id=%d agent=%s reservation=%d tokens=%d cost=%.8f",
			res.TaskID, res.CampaignID, g.agentName, res.ID, res.ReservedTokens, res.ReservedCost)
	}
	return res, nil
}

func (g *BudgetGuardProvider) finalizeReservation(ctx context.Context, res *db.BudgetReservation, usage llm.Usage, callErr error, abortedEarly bool) {
	if res == nil || g == nil || g.store == nil {
		return
	}
	// Detach from caller cancellation so pause/timeout/campaign-stop never leaves
	// a reservation stranded in status='reserved'.
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), budgetCleanupTimeout)
	defer cancel()

	actualTokens := usageTotalTokens(usage)
	if (callErr != nil || abortedEarly) && actualTokens == 0 {
		if relErr := g.store.ReleaseLLMBudget(cleanupCtx, res.ID); relErr != nil {
			log.Printf("[budget-guard] task_id=%d campaign_id=%d agent=%s release reservation=%d failed: %v",
				res.TaskID, res.CampaignID, g.agentName, res.ID, relErr)
		} else {
			log.Printf("[budget-guard] release task_id=%d campaign_id=%d agent=%s reservation=%d",
				res.TaskID, res.CampaignID, g.agentName, res.ID)
		}
		return
	}

	actualCost := db.ComputeCostUSD(
		res.Pricing,
		int64(usage.InputTokens),
		int64(usage.OutputTokens),
		int64(usage.CacheReadTokens),
		int64(usage.CacheWriteTokens),
	)
	newlyExhausted, settleErr := g.store.SettleLLMBudget(cleanupCtx, res.ID, actualTokens, actualCost)
	if settleErr != nil {
		log.Printf("[budget-guard] task_id=%d campaign_id=%d agent=%s settle reservation=%d failed: %v",
			res.TaskID, res.CampaignID, g.agentName, res.ID, settleErr)
		return
	}
	log.Printf("[budget-guard] settle task_id=%d campaign_id=%d agent=%s reservation=%d tokens=%d cost=%.8f exhausted=%v",
		res.TaskID, res.CampaignID, g.agentName, res.ID, actualTokens, actualCost, newlyExhausted)
	if len(newlyExhausted) > 0 && g.onBudgetExhausted != nil {
		reason := newlyExhausted[0]
		g.onBudgetExhausted(cleanupCtx, &db.ErrBudgetExceeded{
			Scope:      db.ScopeForStopReason(reason),
			Reason:     reason,
			CampaignID: res.CampaignID,
			TaskID:     res.TaskID,
			Detail:     "budget reached limit on settlement",
		})
	}
}

// withOutputCap ensures every guarded provider call carries an explicit output
// cap so the conservative reservation cannot underestimate provider default
// output (models with profile max_tokens=0 often default above 8k).
func (g *BudgetGuardProvider) withOutputCap(req llm.CompletionRequest) llm.CompletionRequest {
	if req.MaxTokens > 0 {
		return req
	}
	cap := 0
	if g.defaultMaxTokens != nil {
		cap = g.defaultMaxTokens()
	}
	if cap <= 0 {
		cap = DefaultBudgetGuardMaxOutputTokens
	}
	req.MaxTokens = cap
	return req
}

// Complete implements llm.Provider for non-streaming calls, reserving before
// calling inner and settling or releasing afterwards.
func (g *BudgetGuardProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	req = g.withOutputCap(req)
	res, err := g.reserve(ctx, req)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	msg, stopReason, usage, callErr := g.inner.Complete(ctx, req)
	g.finalizeReservation(ctx, res, usage, callErr, false)
	return msg, stopReason, usage, callErr
}

// Stream implements llm.Provider for streaming calls, preserving all streamed
// events and usage reporting while enforcing pre-call reservation and guaranteed
// post-call settlement/release.
func (g *BudgetGuardProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		req = g.withOutputCap(req)
		res, err := g.reserve(ctx, req)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}

		var (
			usage        llm.Usage
			finalized    bool
			abortedEarly bool
		)
		finish := func(callErr error) {
			if finalized {
				return
			}
			finalized = true
			g.finalizeReservation(ctx, res, usage, callErr, abortedEarly)
		}
		defer func() { finish(ctx.Err()) }()

		for ev, streamErr := range g.inner.Stream(ctx, req) {
			if streamErr != nil {
				finish(streamErr)
				yield(ev, streamErr)
				return
			}
			if ev.Usage != (llm.Usage{}) {
				// MergeEcho matches llm.Accumulator.Add so echoed Anthropic input/cache
				// counts across message_start and message_delta are never double-counted.
				usage.MergeEcho(ev.Usage)
			}
			if !yield(ev, nil) {
				abortedEarly = true
				finish(ctx.Err())
				return
			}
		}

		finish(nil)
	}
}
