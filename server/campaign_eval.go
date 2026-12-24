package server

import (
	"context"
	"database/sql"
	"log"
	"strconv"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

const (
	// campaignEvalInterval is the production evaluation cadence (SPEC RF-11/RNF-01:
	// 5s ticker guarantees detection well within <=30s). Injectable in tests via
	// SetInterval / SetCampaignEvalInterval.
	campaignEvalInterval = 5 * time.Second

	// defaultStaleReservationAge is the minimum age before an orphaned 'reserved'
	// row in llm_budget_reservations is released on boot or periodic sweep.
	// In production, computeStaleReservationAge raises this to
	// max(15m, max(agents.run_seconds) + 5m) so legitimate long runs are never cut.
	defaultStaleReservationAge     = 15 * time.Minute
	staleReservationMargin         = 5 * time.Minute
	staleReservationSweepFrequency = 60 * time.Second

	// campaignStopDrainGrace bounds how long StopTask waits for in-flight
	// planner/worker runs to unwind after cancelExec(AbortCampaignStopped) before
	// sweeping any remaining 'running' intents directly in PostgreSQL.
	campaignStopDrainGrace = 5 * time.Second

	budgetEvalFloatEpsilon = 1e-9
)

// CampaignEvaluator enforces shared campaign and per-task hard budgets (time,
// tokens, cost) for active bounty tasks via a single background ticker plus
// point checks (pre-planner, pre-worker-claim, resume, boot) and immediate
// callbacks from BudgetGuardProvider.
//
// There is intentionally NO request-count hard budget or stop condition in P0.
// Stagnation evaluation (T9) is left as a clean hook point.
type CampaignEvaluator struct {
	m      *Manager
	engine *Engine

	mu            sync.RWMutex
	baseCtx       context.Context
	interval      time.Duration
	staleAge      time.Duration
	drainGrace    time.Duration
	nowFn         func() time.Time
	onTaskStopped func()

	wake     chan struct{}
	reconfig chan struct{}

	// evalMu serializes full evaluation passes while allowing budget stop
	// triggers to execute without blocking on ticker sleeps.
	evalMu sync.Mutex
	stopWG sync.WaitGroup
}

// NewCampaignEvaluator builds a CampaignEvaluator bound to m and engine.
func NewCampaignEvaluator(m *Manager, engine *Engine) *CampaignEvaluator {
	var pg *db.DB
	if m != nil {
		pg = m.pg
	}
	return &CampaignEvaluator{
		m:          m,
		engine:     engine,
		baseCtx:    context.Background(),
		interval:   campaignEvalInterval,
		staleAge:   computeStaleReservationAge(pg),
		drainGrace: campaignStopDrainGrace,
		nowFn:      time.Now,
		wake:       make(chan struct{}, 1),
		reconfig:   make(chan struct{}, 1),
	}
}

func computeStaleReservationAge(pg *db.DB) time.Duration {
	age := defaultStaleReservationAge
	if pg == nil {
		return age
	}
	var maxRunSecs int
	if err := pg.QueryRow(`SELECT COALESCE(MAX(run_seconds), 0) FROM agents`).Scan(&maxRunSecs); err == nil && maxRunSecs > 0 {
		candidate := time.Duration(maxRunSecs)*time.Second + staleReservationMargin
		if candidate > age {
			age = candidate
		}
	}
	return age
}

// SetInterval configures the background evaluation ticker interval (primarily
// for tests). If Run is already active, the ticker resets immediately.
func (ce *CampaignEvaluator) SetInterval(d time.Duration) {
	if ce == nil || d <= 0 {
		return
	}
	ce.mu.Lock()
	ce.interval = d
	ce.mu.Unlock()
	select {
	case ce.reconfig <- struct{}{}:
	default:
	}
}

// Interval returns the current evaluation ticker interval.
func (ce *CampaignEvaluator) Interval() time.Duration {
	if ce == nil {
		return campaignEvalInterval
	}
	ce.mu.RLock()
	defer ce.mu.RUnlock()
	return ce.interval
}

// SetStaleReservationAge overrides the staleness threshold used by
// ExpireStaleReservations on boot and periodic sweeps.
func (ce *CampaignEvaluator) SetStaleReservationAge(d time.Duration) {
	if ce == nil || d < 0 {
		return
	}
	ce.mu.Lock()
	ce.staleAge = d
	ce.mu.Unlock()
}

// SetDrainGrace overrides the drain grace period after cancelling in-flight runs.
func (ce *CampaignEvaluator) SetDrainGrace(d time.Duration) {
	if ce == nil || d < 0 {
		return
	}
	ce.mu.Lock()
	ce.drainGrace = d
	ce.mu.Unlock()
}

// SetNowFunc overrides the wall-clock function used during evaluation (for tests).
func (ce *CampaignEvaluator) SetNowFunc(fn func() time.Time) {
	if ce == nil {
		return
	}
	ce.mu.Lock()
	if fn == nil {
		ce.nowFn = time.Now
	} else {
		ce.nowFn = fn
	}
	ce.mu.Unlock()
}

// SetOnTaskStopped wires a callback invoked whenever a bounty task transitions
// to done via campaign stop (e.g. to trigger concurrency slot reconciliation).
func (ce *CampaignEvaluator) SetOnTaskStopped(fn func()) {
	if ce == nil {
		return
	}
	ce.mu.Lock()
	ce.onTaskStopped = fn
	ce.mu.Unlock()
}

func (ce *CampaignEvaluator) now() time.Time {
	ce.mu.RLock()
	fn := ce.nowFn
	ce.mu.RUnlock()
	if fn == nil {
		return time.Now().UTC()
	}
	return fn().UTC()
}

func (ce *CampaignEvaluator) getStaleAge() time.Duration {
	ce.mu.RLock()
	defer ce.mu.RUnlock()
	return ce.staleAge
}

func (ce *CampaignEvaluator) getDrainGrace() time.Duration {
	ce.mu.RLock()
	defer ce.mu.RUnlock()
	return ce.drainGrace
}

func (ce *CampaignEvaluator) getBaseCtx() context.Context {
	ce.mu.RLock()
	ctx := ce.baseCtx
	ce.mu.RUnlock()
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func (ce *CampaignEvaluator) notifyTaskStopped() {
	ce.mu.RLock()
	fn := ce.onTaskStopped
	ce.mu.RUnlock()
	if fn != nil {
		fn()
	}
}

// Wait blocks until all asynchronous budget-stop goroutines spawned by
// HandleBudgetExceeded have completed (useful for graceful shutdown and tests).
func (ce *CampaignEvaluator) Wait() {
	if ce == nil {
		return
	}
	ce.stopWG.Wait()
}

// Wake nudges the background evaluator loop to run an evaluation pass immediately.
func (ce *CampaignEvaluator) Wake() {
	if ce == nil {
		return
	}
	select {
	case ce.wake <- struct{}{}:
	default:
	}
}

// RecoverOnBoot performs startup recovery before live engine loops resume:
//  1. Expire orphaned 'reserved' LLM budget reservations older than staleAge;
//  2. Backfill any missing campaign clock_started_at for already-started bounty tasks;
//  3. Normalize leftover 'running' intents on terminal/stopped tasks to 'stopped';
//  4. Immediately evaluate active (non-paused, non-queued, started) bounty tasks
//     so already-expired tasks stop before starting new LLM rounds.
func (ce *CampaignEvaluator) RecoverOnBoot(ctx context.Context) {
	if ce == nil || ce.m == nil || ce.m.pg == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ce.mu.Lock()
	ce.baseCtx = ctx
	ce.mu.Unlock()

	staleAge := ce.getStaleAge()
	if released, err := ce.m.pg.ExpireStaleReservations(ctx, staleAge); err != nil {
		log.Printf("[campaign-eval] boot expire stale reservations failed: %v", err)
	} else if released > 0 {
		log.Printf("[campaign-eval] boot released %d stale LLM budget reservation(s) (older_than=%s)", released, staleAge)
	}

	if err := ce.m.pg.EnsureCampaignClocksFromStartedTasks(ctx); err != nil {
		log.Printf("[campaign-eval] boot ensure campaign clocks failed: %v", err)
	}

	if normalized, err := ce.m.pg.StopRunningIntentsForTerminalTasks(ctx); err != nil {
		log.Printf("[campaign-eval] boot normalize terminal running intents failed: %v", err)
	} else if normalized > 0 {
		log.Printf("[campaign-eval] boot normalized %d running intent(s) on terminal/stopped tasks to stopped", normalized)
	}

	ce.EvaluateOnce(ctx)
}

// Run drives the single periodic campaign evaluator ticker and wake loop until
// ctx is cancelled.
func (ce *CampaignEvaluator) Run(ctx context.Context) {
	if ce == nil || ce.m == nil || ce.m.pg == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ce.mu.Lock()
	ce.baseCtx = ctx
	interval := ce.interval
	ce.mu.Unlock()

	if interval <= 0 {
		interval = campaignEvalInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	lastSweep := time.Now()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ce.reconfig:
			d := ce.Interval()
			if d <= 0 {
				d = campaignEvalInterval
			}
			ticker.Reset(d)
		case <-ce.wake:
			ce.EvaluateOnce(ctx)
		case <-ticker.C:
			ce.EvaluateOnce(ctx)
			if time.Since(lastSweep) >= staleReservationSweepFrequency {
				lastSweep = time.Now()
				if released, err := ce.m.pg.ExpireStaleReservations(ctx, ce.getStaleAge()); err != nil {
					log.Printf("[campaign-eval] periodic expire stale reservations failed: %v", err)
				} else if released > 0 {
					log.Printf("[campaign-eval] periodic sweep released %d stale LLM budget reservation(s)", released)
				}
			}
		}
	}
}

// evalDecision classifies what hard stop condition (if any) applies to an
// active bounty task row.
type evalDecision struct {
	triggered     bool
	legacyTimeout bool   // legacy timeout_seconds tied or preceded budget deadline
	scope         string // "campaign" or "task"
	reason        string // db.StopReason*
}

// evaluateBountyHardBudget evaluates hard time, token, and cost conditions for
// one active bounty row against now. Legacy timeout_seconds wins ties.
// There is intentionally no request-count condition.
func evaluateBountyHardBudget(row db.ActiveBountyEvalRow, now time.Time) evalDecision {
	legacyDue := row.DeadlineAt != nil && !now.Before(*row.DeadlineAt)

	// 1. Shared campaign pool time limit.
	if row.CampaignBudget.TimeSeconds > 0 && row.ClockStartedAt != nil {
		campDeadline := row.ClockStartedAt.Add(time.Duration(row.CampaignBudget.TimeSeconds) * time.Second)
		if !now.Before(campDeadline) {
			if legacyDue && !row.DeadlineAt.After(campDeadline) {
				return evalDecision{triggered: true, legacyTimeout: true}
			}
			return evalDecision{
				triggered: true,
				scope:     db.BudgetScopeCampaign,
				reason:    db.StopReasonCampaignBudgetTimeExhausted,
			}
		}
	}

	// 2. Shared campaign pool tokens / cost limits (consumed >= limit).
	if row.CampaignBudget.MaxTokens > 0 && row.CampaignTokensConsumed >= row.CampaignBudget.MaxTokens {
		if legacyDue {
			return evalDecision{triggered: true, legacyTimeout: true}
		}
		return evalDecision{
			triggered: true,
			scope:     db.BudgetScopeCampaign,
			reason:    db.StopReasonCampaignBudgetTokensExhausted,
		}
	}
	if row.CampaignBudget.MaxCostUSD > 0 && row.CampaignCostConsumed+budgetEvalFloatEpsilon >= row.CampaignBudget.MaxCostUSD {
		if legacyDue {
			return evalDecision{triggered: true, legacyTimeout: true}
		}
		return evalDecision{
			triggered: true,
			scope:     db.BudgetScopeCampaign,
			reason:    db.StopReasonCampaignBudgetCostExhausted,
		}
	}

	// 3. Per-task time limit.
	if row.EffectiveBudget.TimeSeconds > 0 && row.FirstRunAt != nil {
		taskDeadline := row.FirstRunAt.Add(time.Duration(row.EffectiveBudget.TimeSeconds) * time.Second)
		if !now.Before(taskDeadline) {
			if legacyDue && !row.DeadlineAt.After(taskDeadline) {
				return evalDecision{triggered: true, legacyTimeout: true}
			}
			return evalDecision{
				triggered: true,
				scope:     db.BudgetScopeTask,
				reason:    db.StopReasonBudgetTimeExhausted,
			}
		}
	}

	// 4. Per-task tokens / cost limits (0 = no per-task cap; campaign pool above applies).
	if row.EffectiveBudget.MaxTokens > 0 && row.TaskTokensConsumed >= row.EffectiveBudget.MaxTokens {
		if legacyDue {
			return evalDecision{triggered: true, legacyTimeout: true}
		}
		return evalDecision{
			triggered: true,
			scope:     db.BudgetScopeTask,
			reason:    db.StopReasonBudgetTokensExhausted,
		}
	}
	if row.EffectiveBudget.MaxCostUSD > 0 && row.TaskCostConsumed+budgetEvalFloatEpsilon >= row.EffectiveBudget.MaxCostUSD {
		if legacyDue {
			return evalDecision{triggered: true, legacyTimeout: true}
		}
		return evalDecision{
			triggered: true,
			scope:     db.BudgetScopeTask,
			reason:    db.StopReasonBudgetCostExhausted,
		}
	}

	// 5. Stagnation: only when enabled, window elapsed since last relevant
	// progress (or first run), and ZERO open/running intents. Active workers/LLM
	// calls are additionally checked by the evaluator before stopping.
	if row.EffectiveStagnation.Enabled && row.EffectiveStagnation.WindowSeconds > 0 && row.FirstRunAt != nil && row.ActiveIntents == 0 {
		last := *row.FirstRunAt
		if row.LastProgressAt != nil {
			last = *row.LastProgressAt
		}
		window := time.Duration(row.EffectiveStagnation.WindowSeconds) * time.Second
		if !now.Before(last.Add(window)) {
			if legacyDue {
				return evalDecision{triggered: true, legacyTimeout: true}
			}
			return evalDecision{
				triggered: true,
				scope:     db.BudgetScopeTask,
				reason:    db.StopReasonStagnated,
			}
		}
	}
	return evalDecision{}
}

// legacyTimeoutDue reports whether taskID's legacy timeout_seconds deadline is
// already due for the evaluator's clock. Used to preserve timeout precedence
// before any campaign/budget stop barrier or callback is applied.
func (ce *CampaignEvaluator) legacyTimeoutDue(taskID int64) bool {
	if ce == nil || ce.m == nil || ce.m.pg == nil || taskID <= 0 {
		return false
	}
	var deadline sql.NullTime
	var timeoutSec int
	if err := ce.m.pg.QueryRow(`SELECT deadline_at, COALESCE(timeout_seconds,0) FROM tasks WHERE id=$1`, taskID).Scan(&deadline, &timeoutSec); err != nil {
		return false
	}
	return timeoutSec > 0 && deadline.Valid && !ce.now().Before(deadline.Time)
}

// taskBusy reports whether a task currently has an active planner/worker LLM
// call or an in-flight task operation. Stagnation never fires while busy.
func (ce *CampaignEvaluator) taskBusy(taskID int64) bool {
	if ce == nil || ce.engine == nil || taskID <= 0 {
		return false
	}
	str := strconv.FormatInt(taskID, 10)
	return ce.engine.inflightCount(str) > 0 || ce.engine.ActiveLLMCalls(str) > 0
}

// EvaluateOnce scans all active (non-terminal, non-paused, non-queued, started)
// bounty tasks and enforces any triggered campaign or task hard budget limits.
func (ce *CampaignEvaluator) EvaluateOnce(ctx context.Context) {
	if ce == nil || ce.m == nil || ce.m.pg == nil {
		return
	}
	if ctx == nil {
		ctx = ce.getBaseCtx()
	}
	if ctx.Err() != nil {
		return
	}

	ce.evalMu.Lock()
	defer ce.evalMu.Unlock()

	rows, err := ce.m.pg.ListActiveBountyTasksForEval(ctx)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[campaign-eval] list active bounty tasks failed: %v", err)
		}
		return
	}
	if len(rows) == 0 {
		return
	}

	now := ce.now()
	stoppedCampaigns := make(map[int64]bool)

	for _, row := range rows {
		if ctx.Err() != nil {
			return
		}
		if stoppedCampaigns[row.CampaignID] {
			continue
		}
		taskIDStr := strconv.FormatInt(row.TaskID, 10)
		if ce.skipInMemory(taskIDStr) {
			continue
		}
		dec := evaluateBountyHardBudget(row, now)
		if !dec.triggered {
			continue
		}
		if dec.reason == db.StopReasonStagnated && ce.taskBusy(row.TaskID) {
			continue
		}
		if dec.legacyTimeout {
			ce.deferToLegacyTimeout(ctx, row.TaskID)
			continue
		}
		if dec.scope == db.BudgetScopeCampaign {
			stoppedCampaigns[row.CampaignID] = true
			if _, err := ce.StopCampaign(ctx, row.CampaignID, dec.reason, row.TaskID, nil); err != nil {
				log.Printf("[campaign-eval] stop campaign_id=%d reason=%s failed: %v", row.CampaignID, dec.reason, err)
			}
			continue
		}
		if _, err := ce.StopTask(ctx, row.TaskID, dec.reason, nil); err != nil {
			log.Printf("[campaign-eval] stop task_id=%d campaign_id=%d reason=%s failed: %v", row.TaskID, row.CampaignID, dec.reason, err)
		}
	}
}

// EvaluateTaskNow performs a synchronous point check for a single bounty task
// (used before planner rounds and before worker intent claims). Returns
// stopped=true when the task is (or just became) stopped or deferred to legacy
// timeout so the caller must not start new work.
func (ce *CampaignEvaluator) EvaluateTaskNow(ctx context.Context, t *Task) (stopped bool, reason string) {
	return ce.evaluateTask(ctx, t, false)
}

// EvaluateTaskOnResume evaluates a bounty task immediately upon resume (after
// PostgreSQL has cleared paused=false, while admission still holds the
// temporary engine pause barrier so no worker can claim before the check runs).
func (ce *CampaignEvaluator) EvaluateTaskOnResume(ctx context.Context, t *Task) (stopped bool, reason string) {
	return ce.evaluateTask(ctx, t, true)
}

func (ce *CampaignEvaluator) evaluateTask(ctx context.Context, t *Task, ignoreEnginePause bool) (stopped bool, reason string) {
	if ce == nil || t == nil || ce.m == nil || ce.m.pg == nil {
		return false, ""
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.EngagementMode != db.EngagementModeBounty {
		return false, ""
	}
	if isTerminalStatus(lifecycle.Status) {
		return true, lifecycle.Status
	}
	if ce.engine != nil && ce.engine.isCampaignStopping(t.ID) {
		return true, "campaign_stopping"
	}
	if ignoreEnginePause {
		if ce.engine != nil && (ce.engine.IsDeleting(t.ID) || ce.engine.isSettling(t.ID)) {
			return false, ""
		}
	} else if ce.skipInMemory(t.ID) {
		return false, ""
	}
	taskNum, err := parseTaskID(t.ID)
	if err != nil {
		return false, ""
	}
	if ctx == nil {
		ctx = ce.getBaseCtx()
	}

	row, err := ce.m.pg.GetBountyTaskForEval(ctx, taskNum)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[campaign-eval] point check task_id=%d failed: %v", taskNum, err)
		}
		return false, ""
	}
	if row == nil {
		// Task might have already been stopped/terminal in DB.
		if pt, gErr := ce.m.pg.GetTask(taskNum); gErr == nil && pt != nil && isTerminalStatus(pt.Status) {
			return true, pt.Status
		}
		return false, ""
	}

	dec := evaluateBountyHardBudget(*row, ce.now())
	if !dec.triggered {
		return false, ""
	}
	if dec.reason == db.StopReasonStagnated && ce.taskBusy(row.TaskID) {
		return false, ""
	}
	if dec.legacyTimeout {
		ce.deferToLegacyTimeout(ctx, row.TaskID)
		return true, "timeout"
	}
	if dec.scope == db.BudgetScopeCampaign {
		if _, err := ce.StopCampaign(ctx, row.CampaignID, dec.reason, row.TaskID, nil); err != nil {
			log.Printf("[campaign-eval] point check stop campaign_id=%d reason=%s failed: %v", row.CampaignID, dec.reason, err)
		}
		return true, dec.reason
	}
	if _, err := ce.StopTask(ctx, row.TaskID, dec.reason, nil); err != nil {
		log.Printf("[campaign-eval] point check stop task_id=%d campaign_id=%d reason=%s failed: %v", row.TaskID, row.CampaignID, dec.reason, err)
	}
	return true, dec.reason
}

// HandleBudgetExceeded is the non-blocking callback invoked by
// BudgetGuardProvider (and engine fallback paths) when an LLM call is denied or
// exhausts a budget limit on settlement. It installs the in-memory stop barrier
// immediately and drives the controlled DB CAS + drain stop asynchronously so
// the calling planner/worker goroutine never deadlocks waiting on itself to drain.
func (ce *CampaignEvaluator) HandleBudgetExceeded(be *db.ErrBudgetExceeded) {
	if ce == nil || be == nil || ce.m == nil || ce.m.pg == nil {
		return
	}
	// Legacy timeout wins ties and earlier deadlines. Never install a campaign
	// stop barrier or persist a budget reason when the timeout is already due.
	if be.TaskID > 0 && ce.legacyTimeoutDue(be.TaskID) {
		ce.deferToLegacyTimeout(ce.getBaseCtx(), be.TaskID)
		return
	}
	taskIDStr := strconv.FormatInt(be.TaskID, 10)
	if ce.engine != nil && be.TaskID > 0 && !ce.engine.isSettling(taskIDStr) {
		ce.engine.markCampaignStopping(taskIDStr)
	}

	detail := map[string]any{
		"source": "llm_budget_guard",
		"scope":  be.Scope,
	}
	ce.stopWG.Add(1)
	go func() {
		defer ce.stopWG.Done()
		ctx := ce.getBaseCtx()
		if ctx.Err() != nil {
			return
		}
		if be.Scope == db.BudgetScopeCampaign && be.CampaignID > 0 {
			if _, err := ce.StopCampaign(ctx, be.CampaignID, be.Reason, be.TaskID, detail); err != nil {
				log.Printf("[campaign-eval] handle budget exceeded stop campaign_id=%d task_id=%d reason=%s failed: %v",
					be.CampaignID, be.TaskID, be.Reason, err)
			}
		} else if be.TaskID > 0 {
			if _, err := ce.StopTask(ctx, be.TaskID, be.Reason, detail); err != nil {
				log.Printf("[campaign-eval] handle budget exceeded stop task_id=%d campaign_id=%d reason=%s failed: %v",
					be.TaskID, be.CampaignID, be.Reason, err)
			}
		}
		ce.Wake()
	}()
}

// StopTask performs an idempotent, thread-safe controlled stop for one bounty
// task: installs the execution barrier, commits first-winner DB CAS, cancels
// and drains in-flight runs with agent.AbortCampaignStopped, and sweeps any
// remaining 'running' intents to 'stopped'.
func (ce *CampaignEvaluator) StopTask(ctx context.Context, taskID int64, reason string, detail map[string]any) (bool, error) {
	if ce == nil || ce.m == nil || ce.m.pg == nil || taskID <= 0 {
		return false, nil
	}
	if ctx == nil {
		ctx = ce.getBaseCtx()
	}
	taskIDStr := strconv.FormatInt(taskID, 10)

	// Legacy timeout settlement already won for this task; never override it.
	if ce.engine != nil && ce.engine.isSettling(taskIDStr) {
		return false, nil
	}
	if ce.legacyTimeoutDue(taskID) {
		ce.deferToLegacyTimeout(ctx, taskID)
		return false, nil
	}
	// Stagnation must never stop while a planner/worker is active. The DB CAS
	// also re-checks open/running intents in the same transaction.
	if reason == db.StopReasonStagnated && ce.taskBusy(taskID) {
		return false, nil
	}

	// Install stop barrier before DB CAS so no new planner round or worker claim
	// can sneak in during the commit window.
	if ce.engine != nil {
		ce.engine.markCampaignStopping(taskIDStr)
	}

	// Use a cleanup-safe context for the DB CAS so an expiring parent ctx doesn't
	// leave the barrier half-committed.
	dbCtx, dbCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer dbCancel()

	won, campID, err := ce.m.StopTaskCampaign(dbCtx, taskIDStr, reason, detail)
	if err != nil {
		if ce.engine != nil {
			ce.engine.clearCampaignStopping(taskIDStr)
		}
		return false, err
	}
	if !won {
		// Another stop reason or terminal status (e.g. timeout) already won.
		// Always clear a barrier installed above so a terminal task is never
		// left permanently blocked from a legitimate later revive/resume.
		if ce.engine != nil {
			ce.engine.clearCampaignStopping(taskIDStr)
		}
		return false, nil
	}

	// Cancel in-flight planner/worker runs with the canonical campaign_stopped cause.
	if ce.engine != nil {
		ce.engine.cancelExec(taskIDStr, agent.AbortCampaignStopped)
		ce.drainTaskInflight(dbCtx, taskIDStr)
	}

	// Unconditionally sweep any remaining 'running' intents to 'stopped' so no
	// phantom running intent ever survives a budget stop.
	if stoppedIntents, sErr := ce.m.pg.StopRunningIntentsForTask(dbCtx, taskID); sErr != nil {
		log.Printf("[campaign-stop] task_id=%d campaign_id=%d mode=%s reason=%s stop_running_intents_err=%v",
			taskID, campID, db.EngagementModeBounty, reason, sErr)
	} else if stoppedIntents > 0 {
		log.Printf("[campaign-stop] task_id=%d campaign_id=%d mode=%s reason=%s normalized_intents=%d",
			taskID, campID, db.EngagementModeBounty, reason, stoppedIntents)
	}

	log.Printf("[campaign-stop] task_id=%d campaign_id=%d mode=%s reason=%s",
		taskID, campID, db.EngagementModeBounty, reason)

	ce.notifyTaskStopped()
	return true, nil
}

// StopCampaign stops all active (non-paused, non-queued, non-terminal, started)
// bounty tasks linked to campaignID (plus optional triggerTaskID even if its
// first_run_at was not yet stamped, e.g. budget exhaustion during goal breakdown).
// Individual tasks whose legacy timeout_seconds tied or preceded the campaign
// deadline are deferred to legacy timeout settlement instead of campaign stop.
func (ce *CampaignEvaluator) StopCampaign(ctx context.Context, campaignID int64, reason string, triggerTaskID int64, detail map[string]any) ([]int64, error) {
	if ce == nil || ce.m == nil || ce.m.pg == nil || campaignID <= 0 {
		return nil, nil
	}
	if ctx == nil {
		ctx = ce.getBaseCtx()
	}

	dbCtx, dbCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer dbCancel()

	rows, err := ce.m.pg.ListActiveBountyTasksForCampaignEval(dbCtx, campaignID)
	if err != nil {
		return nil, err
	}

	now := ce.now()
	targetIDs := make([]int64, 0, len(rows)+1)
	seen := make(map[int64]bool, len(rows)+1)
	deferredLegacy := make(map[int64]bool)

	for _, row := range rows {
		taskIDStr := strconv.FormatInt(row.TaskID, 10)
		if ce.skipInMemory(taskIDStr) {
			continue
		}
		// Legacy timeout tie-breaker per task: if this task's legacy deadline_at
		// already expired at or before the campaign deadline, let timeout win.
		if row.DeadlineAt != nil && !now.Before(*row.DeadlineAt) {
			tieLegacy := true
			if reason == db.StopReasonCampaignBudgetTimeExhausted && row.CampaignBudget.TimeSeconds > 0 && row.ClockStartedAt != nil {
				campDeadline := row.ClockStartedAt.Add(time.Duration(row.CampaignBudget.TimeSeconds) * time.Second)
				tieLegacy = !row.DeadlineAt.After(campDeadline)
			}
			if tieLegacy {
				deferredLegacy[row.TaskID] = true
				ce.deferToLegacyTimeout(ctx, row.TaskID)
				continue
			}
		}
		targetIDs = append(targetIDs, row.TaskID)
		seen[row.TaskID] = true
	}

	// Ensure the triggering task itself is also stopped even if it hit budget
	// exhaustion before first_run_at was stamped (e.g. during DecomposeGoals).
	if triggerTaskID > 0 && !seen[triggerTaskID] && !deferredLegacy[triggerTaskID] {
		taskIDStr := strconv.FormatInt(triggerTaskID, 10)
		if !ce.skipInMemory(taskIDStr) {
			targetIDs = append(targetIDs, triggerTaskID)
			seen[triggerTaskID] = true
		}
	}

	// Immediately install stop barriers and cancel all target tasks in parallel
	// before draining so no sibling task burns extra calls while another drains.
	if ce.engine != nil {
		for _, tid := range targetIDs {
			idStr := strconv.FormatInt(tid, 10)
			ce.engine.markCampaignStopping(idStr)
			ce.engine.cancelExec(idStr, agent.AbortCampaignStopped)
		}
	}

	stopped := make([]int64, 0, len(targetIDs))
	var firstErr error
	for _, tid := range targetIDs {
		won, sErr := ce.StopTask(ctx, tid, reason, detail)
		if sErr != nil && firstErr == nil {
			firstErr = sErr
			continue
		}
		if won {
			stopped = append(stopped, tid)
		}
	}

	if len(stopped) > 0 {
		log.Printf("[campaign-stop] campaign_id=%d mode=%s reason=%s stopped_tasks=%v",
			campaignID, db.EngagementModeBounty, reason, stopped)
	}
	return stopped, firstErr
}

func (ce *CampaignEvaluator) skipInMemory(taskIDStr string) bool {
	if ce.engine == nil {
		return false
	}
	return ce.engine.IsPaused(taskIDStr) || ce.engine.IsDeleting(taskIDStr) || ce.engine.isSettling(taskIDStr)
}

func (ce *CampaignEvaluator) drainTaskInflight(ctx context.Context, taskIDStr string) {
	if ce.engine == nil {
		return
	}
	grace := ce.getDrainGrace()
	deadline := time.Now().Add(grace)
	for ce.engine.inflightCount(taskIDStr) > 0 {
		if time.Now().After(deadline) {
			return
		}
		if sleepCtx(ctx, 20*time.Millisecond) {
			return
		}
	}
}

func (ce *CampaignEvaluator) deferToLegacyTimeout(ctx context.Context, taskID int64) {
	taskIDStr := strconv.FormatInt(taskID, 10)
	if ce.engine != nil && ce.m != nil {
		if t, ok := ce.m.Task(taskIDStr); ok {
			go ce.engine.settleTask(ce.getBaseCtx(), t)
			return
		}
	}
	// Fallback when no live Engine handle exists: persist timeout directly via guarded CAS.
	if ce.m != nil {
		_, _ = ce.m.SetTaskStatusGuarded(taskIDStr, "timeout")
	}
}
