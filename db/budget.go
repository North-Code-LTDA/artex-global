package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

// Reservation statuses stored in llm_budget_reservations.status.
const (
	BudgetReservationStatusReserved = "reserved"
	BudgetReservationStatusSettled  = "settled"
	BudgetReservationStatusReleased = "released"
)

// Budget scopes reported on ErrBudgetExceeded.
const (
	BudgetScopeCampaign = "campaign"
	BudgetScopeTask     = "task"
)

// ErrBudget is a sentinel error wrapped by ErrBudgetExceeded so callers can
// check errors.Is(err, db.ErrBudget) as well as errors.As(err, &target).
var ErrBudget = errors.New("budget exceeded")

// ErrBudgetExceeded is a typed error returned when an atomic LLM budget
// reservation cannot be satisfied under the shared campaign pool or per-task cap.
type ErrBudgetExceeded struct {
	Scope      string // "campaign" or "task"
	Reason     string // StopReason* constant (e.g. campaign_budget_tokens_exhausted)
	CampaignID int64
	TaskID     int64
	Detail     string
}

func (e *ErrBudgetExceeded) Error() string {
	if e == nil {
		return ErrBudget.Error()
	}
	if e.Detail != "" {
		return fmt.Sprintf("%s budget exhausted (%s): %s", e.Scope, e.Reason, e.Detail)
	}
	return fmt.Sprintf("%s budget exhausted (%s)", e.Scope, e.Reason)
}

func (e *ErrBudgetExceeded) Unwrap() error { return ErrBudget }

// IsBudgetExceeded reports whether err wraps an ErrBudgetExceeded.
func IsBudgetExceeded(err error) bool {
	var target *ErrBudgetExceeded
	return errors.As(err, &target)
}

// ScopeForStopReason maps a stop_reason value to BudgetScopeCampaign or BudgetScopeTask.
func ScopeForStopReason(reason string) string {
	if strings.HasPrefix(reason, "campaign_") {
		return BudgetScopeCampaign
	}
	return BudgetScopeTask
}

// IsValidStopReason reports whether reason is one of the persisted stop_reason values.
func IsValidStopReason(reason string) bool {
	switch reason {
	case StopReasonBudgetTimeExhausted,
		StopReasonBudgetTokensExhausted,
		StopReasonBudgetCostExhausted,
		StopReasonStagnated,
		StopReasonCampaignBudgetTimeExhausted,
		StopReasonCampaignBudgetTokensExhausted,
		StopReasonCampaignBudgetCostExhausted:
		return true
	default:
		return false
	}
}

// BudgetReservation represents a persisted reservation row in llm_budget_reservations.
type BudgetReservation struct {
	ID             int64         `json:"id"`
	CampaignID     int64         `json:"campaign_id"`
	TaskID         int64         `json:"task_id"`
	Agent          string        `json:"agent"`
	ReservedTokens int64         `json:"reserved_tokens"`
	ReservedCost   float64       `json:"reserved_cost"`
	Pricing        BudgetPricing `json:"pricing"`
	Status         string        `json:"status"`
	CreatedAt      time.Time     `json:"created_at"`
}

// CampaignBudgetSnapshot is a lightweight counter/limit view of a campaign's
// shared hard budget pool (sourced solely from campaigns + campaign_budget_state,
// never llm_usage).
type CampaignBudgetSnapshot struct {
	CampaignID           int64      `json:"campaign_id"`
	Status               string     `json:"status"`
	Budget               Budget     `json:"budget"`
	ClockStartedAt       *time.Time `json:"clock_started_at,omitempty"`
	TimeElapsedSeconds   int64      `json:"time_elapsed_seconds"`
	TimeRemainingSeconds *int64     `json:"time_remaining_seconds,omitempty"`
	TokensConsumed       int64      `json:"tokens_consumed"`
	TokensReserved       int64      `json:"tokens_reserved"`
	TokensRemaining      *int64     `json:"tokens_remaining,omitempty"`
	CostConsumed         float64    `json:"cost_consumed"`
	CostReserved         float64    `json:"cost_reserved"`
	CostRemaining        *float64   `json:"cost_remaining,omitempty"`
}

// TaskBudgetSnapshot is a lightweight counter/limit view of one bounty task's
// effective budget caps and counters (sourced solely from tasks +
// task_campaign_state, never llm_usage).
type TaskBudgetSnapshot struct {
	TaskID               int64      `json:"task_id"`
	CampaignID           int64      `json:"campaign_id"`
	Status               string     `json:"status"`
	EffectiveBudget      TaskBudget `json:"effective_budget"`
	FirstRunAt           *time.Time `json:"first_run_at,omitempty"`
	DeadlineAt           *time.Time `json:"deadline_at,omitempty"`
	TimeElapsedSeconds   int64      `json:"time_elapsed_seconds"`
	TimeRemainingSeconds *int64     `json:"time_remaining_seconds,omitempty"`
	TokensConsumed       int64      `json:"tokens_consumed"`
	TokensReserved       int64      `json:"tokens_reserved"`
	TokensRemaining      *int64     `json:"tokens_remaining,omitempty"`
	CostConsumed         float64    `json:"cost_consumed"`
	CostReserved         float64    `json:"cost_reserved"`
	CostRemaining        *float64   `json:"cost_remaining,omitempty"`
	StopReason           string     `json:"stop_reason"`
	StoppedAt            *time.Time `json:"stopped_at,omitempty"`
}

// ActiveBountyEvalRow is a consistent snapshot of one active bounty task and
// its shared campaign pool consumed by the campaign evaluator.
type ActiveBountyEvalRow struct {
	TaskID                 int64
	ExplorationID          int64
	TaskStatus             string
	Paused                 bool
	Queued                 bool
	TimeoutSeconds         int
	FirstRunAt             *time.Time
	DeadlineAt             *time.Time
	CampaignID             int64
	EffectiveBudget        TaskBudget
	EffectiveStagnation    Stagnation
	TaskTokensReserved     int64
	TaskTokensConsumed     int64
	TaskCostReserved       float64
	TaskCostConsumed       float64
	LastProgressAt         *time.Time
	StopReason             string
	CampaignBudget         Budget
	ClockStartedAt         *time.Time
	CampaignTokensReserved int64
	CampaignTokensConsumed int64
	CampaignCostReserved   float64
	CampaignCostConsumed   float64
	ActiveIntents          int64
}

// ComputeCostUSD calculates USD cost from token counts and campaign pricing
// rates (USD per 1,000,000 tokens). Negative token counts are clamped to 0.
func ComputeCostUSD(pricing BudgetPricing, input, output, cacheRead, cacheWrite int64) float64 {
	if input < 0 {
		input = 0
	}
	if output < 0 {
		output = 0
	}
	if cacheRead < 0 {
		cacheRead = 0
	}
	if cacheWrite < 0 {
		cacheWrite = 0
	}
	total := float64(input)*pricing.InputUSDPerMillion +
		float64(output)*pricing.OutputUSDPerMillion +
		float64(cacheRead)*pricing.CacheReadUSDPerMillion +
		float64(cacheWrite)*pricing.CacheWriteUSDPerMillion
	if total <= 0 || math.IsNaN(total) || math.IsInf(total, 0) {
		return 0
	}
	return total / 1_000_000.0
}

// normalizeCostNumeric formats a non-negative USD cost to the exact NUMERIC(18,8)
// precision stored in PostgreSQL. Tiny positive costs (< 1e-8) round up to 1e-8
// when conservative=true so a non-zero reservation is never truncated to 0.
func normalizeCostNumeric(v float64, conservative bool) (float64, string) {
	if v <= 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, "0.00000000"
	}
	scaled := math.Round(v * 1e8)
	if conservative && scaled == 0 && v > 0 {
		scaled = 1
	}
	rounded := scaled / 1e8
	return rounded, fmt.Sprintf("%.8f", rounded)
}

// GetTaskBudgetPricing returns the live campaigns.budget.pricing for a bounty task.
func (d *DB) GetTaskBudgetPricing(ctx context.Context, taskID int64) (BudgetPricing, error) {
	if taskID <= 0 {
		return BudgetPricing{}, notFoundErr("task campaign state not found")
	}
	var budgetRaw []byte
	err := d.QueryRowContext(ctx, `
SELECT c.budget
FROM task_campaign_state s
JOIN campaigns c ON c.id = s.campaign_id
JOIN tasks t ON t.id = s.task_id
WHERE s.task_id = $1 AND t.deleted_at IS NULL`, taskID).Scan(&budgetRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return BudgetPricing{}, notFoundErr("task campaign state not found")
	}
	if err != nil {
		return BudgetPricing{}, err
	}
	var b Budget
	if err := json.Unmarshal(budgetRaw, &b); err != nil {
		return BudgetPricing{}, fmt.Errorf("decode campaign.budget: %w", err)
	}
	return b.Pricing, nil
}

// ReserveLLMBudget atomically reserves conservative upper-bound tokens and cost
// against both the shared campaign pool and per-task caps before an LLM call.
//
// Lock order is strictly fixed: campaigns (FOR SHARE) -> campaign_budget_state
// (FOR UPDATE) -> task_campaign_state (FOR UPDATE) -> tasks (FOR SHARE) to
// guarantee deadlock freedom across concurrent reservations, settlements,
// releases, stops, and campaign budget updates.
func (d *DB) ReserveLLMBudget(ctx context.Context, taskID int64, agentName string, reservedTokens int64, reservedCost float64) (*BudgetReservation, error) {
	if taskID <= 0 {
		return nil, validationErr("task_id must be > 0")
	}
	if reservedTokens < 0 {
		return nil, validationErr("reserved_tokens must be >= 0")
	}
	if !isFiniteNonNeg(reservedCost) {
		return nil, validationErr("reserved_cost must be a finite number >= 0")
	}
	resCostVal, resCostStr := normalizeCostNumeric(reservedCost, true)
	agentName = strings.TrimSpace(agentName)

	// Retry once only if a concurrent pre-start campaign reassignment moved the
	// task between the unlocked peek and the locked verify.
	for attempt := 0; attempt < 2; attempt++ {
		tx, err := d.BeginTx(ctx, nil)
		if err != nil {
			return nil, err
		}

		res, retry, err := reserveLLMBudgetInTx(ctx, tx, taskID, agentName, reservedTokens, resCostVal, resCostStr)
		if err != nil {
			_ = tx.Rollback()
			if retry {
				continue
			}
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return res, nil
	}
	return nil, conflictErr("task campaign binding changed concurrently during budget reservation")
}

func reserveLLMBudgetInTx(
	ctx context.Context,
	tx *sql.Tx,
	taskID int64,
	agentName string,
	reservedTokens int64,
	resCostVal float64,
	resCostStr string,
) (*BudgetReservation, bool, error) {
	// Unlocked peek to discover campaign_id so we can lock campaign -> task in strict order.
	var peekCampID int64
	if err := tx.QueryRowContext(ctx, `SELECT campaign_id FROM task_campaign_state WHERE task_id = $1`, taskID).Scan(&peekCampID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, notFoundErr("task campaign state not found")
		}
		return nil, false, err
	}

	// 1. Lock campaign (FOR SHARE, compatible with UpdateCampaign's FOR UPDATE lock order).
	var budgetRaw []byte
	if err := tx.QueryRowContext(ctx, `SELECT budget FROM campaigns WHERE id = $1 FOR SHARE`, peekCampID).Scan(&budgetRaw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, notFoundErr("campaign not found")
		}
		return nil, false, err
	}
	var campBudget Budget
	if err := json.Unmarshal(budgetRaw, &campBudget); err != nil {
		return nil, false, fmt.Errorf("decode campaign.budget: %w", err)
	}

	// 2. Ensure and lock campaign_budget_state (FOR UPDATE).
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO campaign_budget_state(campaign_id) VALUES ($1) ON CONFLICT (campaign_id) DO NOTHING`,
		peekCampID,
	); err != nil {
		return nil, false, err
	}
	var (
		campTokRes  int64
		campTokCons int64
		campCostRes float64
		campCostCon float64
	)
	if err := tx.QueryRowContext(ctx, `
SELECT tokens_reserved, tokens_consumed,
       cost_reserved::double precision, cost_consumed::double precision
FROM campaign_budget_state
WHERE campaign_id = $1
FOR UPDATE`, peekCampID).Scan(&campTokRes, &campTokCons, &campCostRes, &campCostCon); err != nil {
		return nil, false, err
	}

	// 3. Lock task_campaign_state (FOR UPDATE) and verify campaign_id did not change.
	var (
		actualCampID int64
		effBudgetRaw []byte
		taskTokRes   int64
		taskTokCons  int64
		taskCostRes  float64
		taskCostCon  float64
		stopReason   string
	)
	if err := tx.QueryRowContext(ctx, `
SELECT campaign_id, effective_budget,
       tokens_reserved, tokens_consumed,
       cost_reserved::double precision, cost_consumed::double precision,
       stop_reason
FROM task_campaign_state
WHERE task_id = $1
FOR UPDATE`, taskID).Scan(
		&actualCampID, &effBudgetRaw,
		&taskTokRes, &taskTokCons,
		&taskCostRes, &taskCostCon,
		&stopReason,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, notFoundErr("task campaign state not found")
		}
		return nil, false, err
	}
	if actualCampID != peekCampID {
		return nil, true, conflictErr("campaign_id changed")
	}

	var effBudget TaskBudget
	if len(effBudgetRaw) > 0 {
		if err := json.Unmarshal(effBudgetRaw, &effBudget); err != nil {
			return nil, false, fmt.Errorf("decode task_campaign_state.effective_budget: %w", err)
		}
	}

	// 4. Lock tasks row (FOR SHARE) to reject reservations for deleted/terminal tasks.
	var (
		taskStatus string
		deletedAt  sql.NullTime
	)
	if err := tx.QueryRowContext(ctx, `SELECT status, deleted_at FROM tasks WHERE id = $1 FOR SHARE`, taskID).Scan(&taskStatus, &deletedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, notFoundErr("task not found")
		}
		return nil, false, err
	}
	if deletedAt.Valid {
		return nil, false, notFoundErr("task not found")
	}
	if stopReason != "" {
		return nil, false, &ErrBudgetExceeded{
			Scope:      ScopeForStopReason(stopReason),
			Reason:     stopReason,
			CampaignID: actualCampID,
			TaskID:     taskID,
			Detail:     "task campaign already stopped",
		}
	}
	if IsTerminal(taskStatus) {
		return nil, false, conflictErr("task %d is already terminal (%s)", taskID, taskStatus)
	}

	// 5. Validate shared campaign pool limits BEFORE per-task caps so a depleted
	// campaign pool surfaces campaign scope and stops all linked active tasks.
	campTokUsed := campTokCons + campTokRes
	if campBudget.MaxTokens > 0 && (campTokUsed+reservedTokens > campBudget.MaxTokens || (reservedTokens == 0 && campTokUsed >= campBudget.MaxTokens)) {
		return nil, false, &ErrBudgetExceeded{
			Scope:      BudgetScopeCampaign,
			Reason:     StopReasonCampaignBudgetTokensExhausted,
			CampaignID: actualCampID,
			TaskID:     taskID,
			Detail: fmt.Sprintf("needed=%d consumed=%d reserved=%d limit=%d",
				reservedTokens, campTokCons, campTokRes, campBudget.MaxTokens),
		}
	}
	campCostUsed := campCostCon + campCostRes
	if campBudget.MaxCostUSD > 0 && (campCostUsed+resCostVal > campBudget.MaxCostUSD+budgetFloatCompareEpsilon || (resCostVal == 0 && campCostUsed+budgetFloatCompareEpsilon >= campBudget.MaxCostUSD)) {
		return nil, false, &ErrBudgetExceeded{
			Scope:      BudgetScopeCampaign,
			Reason:     StopReasonCampaignBudgetCostExhausted,
			CampaignID: actualCampID,
			TaskID:     taskID,
			Detail: fmt.Sprintf("needed=%.8f consumed=%.8f reserved=%.8f limit=%.8f",
				resCostVal, campCostCon, campCostRes, campBudget.MaxCostUSD),
		}
	}

	// 6. Validate per-task caps (0/absent = no per-task cap; campaign pool still limits).
	taskTokUsed := taskTokCons + taskTokRes
	if effBudget.MaxTokens > 0 && (taskTokUsed+reservedTokens > effBudget.MaxTokens || (reservedTokens == 0 && taskTokUsed >= effBudget.MaxTokens)) {
		return nil, false, &ErrBudgetExceeded{
			Scope:      BudgetScopeTask,
			Reason:     StopReasonBudgetTokensExhausted,
			CampaignID: actualCampID,
			TaskID:     taskID,
			Detail: fmt.Sprintf("needed=%d consumed=%d reserved=%d limit=%d",
				reservedTokens, taskTokCons, taskTokRes, effBudget.MaxTokens),
		}
	}
	taskCostUsed := taskCostCon + taskCostRes
	if effBudget.MaxCostUSD > 0 && (taskCostUsed+resCostVal > effBudget.MaxCostUSD+budgetFloatCompareEpsilon || (resCostVal == 0 && taskCostUsed+budgetFloatCompareEpsilon >= effBudget.MaxCostUSD)) {
		return nil, false, &ErrBudgetExceeded{
			Scope:      BudgetScopeTask,
			Reason:     StopReasonBudgetCostExhausted,
			CampaignID: actualCampID,
			TaskID:     taskID,
			Detail: fmt.Sprintf("needed=%.8f consumed=%.8f reserved=%.8f limit=%.8f",
				resCostVal, taskCostCon, taskCostRes, effBudget.MaxCostUSD),
		}
	}

	// 7. Insert reservation and increment reserved counters atomically.
	var (
		resID     int64
		createdAt time.Time
	)
	if err := tx.QueryRowContext(ctx, `
INSERT INTO llm_budget_reservations(campaign_id, task_id, agent, reserved_tokens, reserved_cost, status)
VALUES ($1, $2, $3, $4, $5::numeric(18,8), $6)
RETURNING id, created_at`,
		actualCampID, taskID, agentName, reservedTokens, resCostStr, BudgetReservationStatusReserved,
	).Scan(&resID, &createdAt); err != nil {
		return nil, false, err
	}

	if _, err := tx.ExecContext(ctx, `
UPDATE campaign_budget_state
SET tokens_reserved = tokens_reserved + $2,
    cost_reserved   = cost_reserved + $3::numeric(18,8),
    updated_at      = now()
WHERE campaign_id = $1`,
		actualCampID, reservedTokens, resCostStr,
	); err != nil {
		return nil, false, err
	}

	if _, err := tx.ExecContext(ctx, `
UPDATE task_campaign_state
SET tokens_reserved = tokens_reserved + $2,
    cost_reserved   = cost_reserved + $3::numeric(18,8),
    updated_at      = now()
WHERE task_id = $1`,
		taskID, reservedTokens, resCostStr,
	); err != nil {
		return nil, false, err
	}

	return &BudgetReservation{
		ID:             resID,
		CampaignID:     actualCampID,
		TaskID:         taskID,
		Agent:          agentName,
		ReservedTokens: reservedTokens,
		ReservedCost:   resCostVal,
		Pricing:        campBudget.Pricing,
		Status:         BudgetReservationStatusReserved,
		CreatedAt:      createdAt.UTC(),
	}, false, nil
}

// SettleLLMBudget transitions one reserved llm_budget_reservations row to
// settled, releases its reserved tokens/cost (clamped >= 0), adds actual usage
// to consumed counters (charging any overrun above reserved to consumed), and
// returns any budget stop reasons whose consumed counter now reached/exceeded
// its configured limit (campaign reasons first, then task reasons).
// Idempotent: settling an already settled/released reservation is a no-op.
func (d *DB) SettleLLMBudget(ctx context.Context, reservationID int64, actualTokens int64, actualCost float64) ([]string, error) {
	if reservationID <= 0 {
		return nil, validationErr("reservation_id must be > 0")
	}
	if actualTokens < 0 {
		actualTokens = 0
	}
	if math.IsNaN(actualCost) || math.IsInf(actualCost, 0) {
		return nil, validationErr("actual_cost must be a finite number")
	}
	if actualCost < 0 {
		actualCost = 0
	}
	_, actualCostStr := normalizeCostNumeric(actualCost, false)

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	// Unlocked peek to establish fixed campaign -> task -> reservation lock order.
	var (
		campaignID int64
		taskID     int64
		peekStatus string
	)
	if err := tx.QueryRowContext(ctx, `
SELECT campaign_id, task_id, status
FROM llm_budget_reservations
WHERE id = $1`, reservationID).Scan(&campaignID, &taskID, &peekStatus); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, notFoundErr("budget reservation not found")
		}
		return nil, err
	}
	if peekStatus != BudgetReservationStatusReserved {
		return nil, nil
	}

	// 1. Lock campaign (FOR SHARE).
	var budgetRaw []byte
	if err := tx.QueryRowContext(ctx, `SELECT budget FROM campaigns WHERE id = $1 FOR SHARE`, campaignID).Scan(&budgetRaw); err != nil {
		return nil, err
	}
	var campBudget Budget
	if err := json.Unmarshal(budgetRaw, &campBudget); err != nil {
		return nil, fmt.Errorf("decode campaign.budget: %w", err)
	}

	// 2. Lock campaign_budget_state (FOR UPDATE).
	campStateExists := true
	var campDummy int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM campaign_budget_state WHERE campaign_id = $1 FOR UPDATE`, campaignID).Scan(&campDummy); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			campStateExists = false
		} else {
			return nil, err
		}
	}

	// 3. Lock task_campaign_state (FOR UPDATE).
	var effBudgetRaw []byte
	hasTaskState := true
	if err := tx.QueryRowContext(ctx, `
SELECT effective_budget
FROM task_campaign_state
WHERE task_id = $1
FOR UPDATE`, taskID).Scan(&effBudgetRaw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			hasTaskState = false
		} else {
			return nil, err
		}
	}
	var effBudget TaskBudget
	if hasTaskState && len(effBudgetRaw) > 0 {
		if err := json.Unmarshal(effBudgetRaw, &effBudget); err != nil {
			return nil, fmt.Errorf("decode task_campaign_state.effective_budget: %w", err)
		}
	}

	// 4. Lock reservation row (FOR UPDATE) and re-check status = 'reserved'.
	var (
		resStatus      string
		reservedTokens int64
		reservedCostTx string
	)
	if err := tx.QueryRowContext(ctx, `
SELECT status, reserved_tokens, reserved_cost::text
FROM llm_budget_reservations
WHERE id = $1
FOR UPDATE`, reservationID).Scan(&resStatus, &reservedTokens, &reservedCostTx); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, notFoundErr("budget reservation not found")
		}
		return nil, err
	}
	if resStatus != BudgetReservationStatusReserved {
		return nil, nil
	}

	// 5. Mark reservation settled.
	if _, err := tx.ExecContext(ctx, `
UPDATE llm_budget_reservations
SET status        = $2,
    actual_tokens = $3,
    actual_cost   = $4::numeric(18,8),
    settled_at    = now()
WHERE id = $1`,
		reservationID, BudgetReservationStatusSettled, actualTokens, actualCostStr,
	); err != nil {
		return nil, err
	}

	// 6. Update campaign_budget_state counters (reserved clamped >= 0, consumed += actual).
	var (
		campTokCons  int64
		campCostCons float64
	)
	if campStateExists {
		if err := tx.QueryRowContext(ctx, `
UPDATE campaign_budget_state
SET tokens_reserved = GREATEST(0, tokens_reserved - $2),
    tokens_consumed = tokens_consumed + $3,
    cost_reserved   = GREATEST(0::numeric(18,8), cost_reserved - $4::numeric(18,8)),
    cost_consumed   = cost_consumed + $5::numeric(18,8),
    updated_at      = now()
WHERE campaign_id = $1
RETURNING tokens_consumed, cost_consumed::double precision`,
			campaignID, reservedTokens, actualTokens, reservedCostTx, actualCostStr,
		).Scan(&campTokCons, &campCostCons); err != nil {
			return nil, err
		}
	}

	// 7. Update task_campaign_state counters (reserved clamped >= 0, consumed += actual).
	var (
		taskTokCons  int64
		taskCostCons float64
	)
	if hasTaskState {
		if err := tx.QueryRowContext(ctx, `
UPDATE task_campaign_state
SET tokens_reserved = GREATEST(0, tokens_reserved - $2),
    tokens_consumed = tokens_consumed + $3,
    cost_reserved   = GREATEST(0::numeric(18,8), cost_reserved - $4::numeric(18,8)),
    cost_consumed   = cost_consumed + $5::numeric(18,8),
    updated_at      = now()
WHERE task_id = $1
RETURNING tokens_consumed, cost_consumed::double precision`,
			taskID, reservedTokens, actualTokens, reservedCostTx, actualCostStr,
		).Scan(&taskTokCons, &taskCostCons); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	// 8. Report limits reached/exceeded by consumed counters (campaign first, then task).
	var exhausted []string
	if campBudget.MaxTokens > 0 && campTokCons >= campBudget.MaxTokens {
		exhausted = append(exhausted, StopReasonCampaignBudgetTokensExhausted)
	}
	if campBudget.MaxCostUSD > 0 && campCostCons+budgetFloatCompareEpsilon >= campBudget.MaxCostUSD {
		exhausted = append(exhausted, StopReasonCampaignBudgetCostExhausted)
	}
	if hasTaskState {
		if effBudget.MaxTokens > 0 && taskTokCons >= effBudget.MaxTokens {
			exhausted = append(exhausted, StopReasonBudgetTokensExhausted)
		}
		if effBudget.MaxCostUSD > 0 && taskCostCons+budgetFloatCompareEpsilon >= effBudget.MaxCostUSD {
			exhausted = append(exhausted, StopReasonBudgetCostExhausted)
		}
	}
	return exhausted, nil
}

// ReleaseLLMBudget transitions one reserved llm_budget_reservations row to
// released and decrements reserved counters (clamped at 0) in both
// campaign_budget_state and task_campaign_state. Idempotent on settled/released rows.
func (d *DB) ReleaseLLMBudget(ctx context.Context, reservationID int64) error {
	if reservationID <= 0 {
		return validationErr("reservation_id must be > 0")
	}

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	var (
		campaignID int64
		taskID     int64
		peekStatus string
	)
	if err := tx.QueryRowContext(ctx, `
SELECT campaign_id, task_id, status
FROM llm_budget_reservations
WHERE id = $1`, reservationID).Scan(&campaignID, &taskID, &peekStatus); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return notFoundErr("budget reservation not found")
		}
		return err
	}
	if peekStatus != BudgetReservationStatusReserved {
		return nil
	}

	released, err := releaseReservationInTx(ctx, tx, reservationID, campaignID, taskID, nil)
	if err != nil {
		return err
	}
	if !released {
		return nil
	}
	return tx.Commit()
}

// releaseReservationInTx acquires locks in fixed order (campaigns ->
// campaign_budget_state -> task_campaign_state -> llm_budget_reservations) and
// releases reservationID if it is still status='reserved' (and older than
// minAgeSecs when non-nil).
func releaseReservationInTx(
	ctx context.Context,
	tx *sql.Tx,
	reservationID, campaignID, taskID int64,
	minAgeSecs *float64,
) (bool, error) {
	// 1. Lock campaign (FOR SHARE).
	var dummy int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM campaigns WHERE id = $1 FOR SHARE`, campaignID).Scan(&dummy); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}

	// 2. Lock campaign_budget_state (FOR UPDATE).
	campStateExists := true
	var campDummy int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM campaign_budget_state WHERE campaign_id = $1 FOR UPDATE`, campaignID).Scan(&campDummy); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			campStateExists = false
		} else {
			return false, err
		}
	}

	// 3. Lock task_campaign_state (FOR UPDATE).
	taskStateExists := true
	var taskDummy int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM task_campaign_state WHERE task_id = $1 FOR UPDATE`, taskID).Scan(&taskDummy); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			taskStateExists = false
		} else {
			return false, err
		}
	}

	// 4. Lock reservation row (FOR UPDATE) and re-verify status (and staleness if requested).
	var (
		resStatus      string
		reservedTokens int64
		reservedCostTx string
		isStale        bool
	)
	if minAgeSecs != nil {
		err := tx.QueryRowContext(ctx, `
SELECT status, reserved_tokens, reserved_cost::text,
       (created_at < now() - make_interval(secs => $2::double precision))
FROM llm_budget_reservations
WHERE id = $1
FOR UPDATE`, reservationID, *minAgeSecs).Scan(&resStatus, &reservedTokens, &reservedCostTx, &isStale)
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if resStatus != BudgetReservationStatusReserved || !isStale {
			return false, nil
		}
	} else {
		err := tx.QueryRowContext(ctx, `
SELECT status, reserved_tokens, reserved_cost::text
FROM llm_budget_reservations
WHERE id = $1
FOR UPDATE`, reservationID).Scan(&resStatus, &reservedTokens, &reservedCostTx)
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if resStatus != BudgetReservationStatusReserved {
			return false, nil
		}
	}

	// 5. Transition reserved -> released and decrement reserved counters (clamped >= 0).
	if _, err := tx.ExecContext(ctx, `
UPDATE llm_budget_reservations
SET status     = $2,
    settled_at = now()
WHERE id = $1`,
		reservationID, BudgetReservationStatusReleased,
	); err != nil {
		return false, err
	}

	if campStateExists {
		if _, err := tx.ExecContext(ctx, `
UPDATE campaign_budget_state
SET tokens_reserved = GREATEST(0, tokens_reserved - $2),
    cost_reserved   = GREATEST(0::numeric(18,8), cost_reserved - $3::numeric(18,8)),
    updated_at      = now()
WHERE campaign_id = $1`,
			campaignID, reservedTokens, reservedCostTx,
		); err != nil {
			return false, err
		}
	}

	if taskStateExists {
		if _, err := tx.ExecContext(ctx, `
UPDATE task_campaign_state
SET tokens_reserved = GREATEST(0, tokens_reserved - $2),
    cost_reserved   = GREATEST(0::numeric(18,8), cost_reserved - $3::numeric(18,8)),
    updated_at      = now()
WHERE task_id = $1`,
			taskID, reservedTokens, reservedCostTx,
		); err != nil {
			return false, err
		}
	}

	return true, nil
}

// ExpireStaleReservations releases all orphaned reservations still in
// status='reserved' with created_at < now() - olderThan, decrementing reserved
// counters safely (clamped >= 0). Never modifies settled or released rows.
func (d *DB) ExpireStaleReservations(ctx context.Context, olderThan time.Duration) (int, error) {
	if olderThan < 0 {
		return 0, validationErr("olderThan must be >= 0")
	}
	secs := olderThan.Seconds()

	type candidate struct {
		id         int64
		campaignID int64
		taskID     int64
	}
	rows, err := d.QueryContext(ctx, `
SELECT id, campaign_id, task_id
FROM llm_budget_reservations
WHERE status = $1
  AND created_at < now() - make_interval(secs => $2::double precision)
ORDER BY campaign_id ASC, task_id ASC, id ASC`,
		BudgetReservationStatusReserved, secs,
	)
	if err != nil {
		return 0, err
	}
	var candidates []candidate
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.id, &c.campaignID, &c.taskID); err != nil {
			rows.Close()
			return 0, err
		}
		candidates = append(candidates, c)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()

	releasedCount := 0
	for _, c := range candidates {
		tx, err := d.BeginTx(ctx, nil)
		if err != nil {
			return releasedCount, err
		}
		released, err := releaseReservationInTx(ctx, tx, c.id, c.campaignID, c.taskID, &secs)
		if err != nil {
			_ = tx.Rollback()
			return releasedCount, err
		}
		if err := tx.Commit(); err != nil {
			return releasedCount, err
		}
		if released {
			releasedCount++
		}
	}
	return releasedCount, nil
}

// EnsureCampaignClockStarted atomically sets campaign_budget_state.clock_started_at
// if it is currently NULL (idempotent). Returns the resulting clock_started_at.
func (d *DB) EnsureCampaignClockStarted(ctx context.Context, campaignID int64, startedAt time.Time) (*time.Time, error) {
	if campaignID <= 0 {
		return nil, validationErr("campaign_id must be > 0")
	}
	if startedAt.IsZero() {
		startedAt = time.Now().UTC()
	} else {
		startedAt = startedAt.UTC()
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO campaign_budget_state(campaign_id, clock_started_at) VALUES ($1, $2) ON CONFLICT (campaign_id) DO NOTHING`,
		campaignID, startedAt,
	); err != nil {
		return nil, err
	}
	var clock time.Time
	if err := tx.QueryRowContext(ctx, `
UPDATE campaign_budget_state
SET clock_started_at = COALESCE(clock_started_at, $2),
    updated_at       = CASE WHEN clock_started_at IS NULL THEN now() ELSE updated_at END
WHERE campaign_id = $1
RETURNING clock_started_at`, campaignID, startedAt).Scan(&clock); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	t := clock.UTC()
	return &t, nil
}

// EnsureCampaignClocksFromStartedTasks backfills missing clock_started_at on
// campaign_budget_state from the earliest first_run_at of any linked bounty task.
// Safe and idempotent on boot recovery.
func (d *DB) EnsureCampaignClocksFromStartedTasks(ctx context.Context) error {
	_, err := d.ExecContext(ctx, `
WITH earliest AS (
    SELECT s.campaign_id, MIN(t.first_run_at) AS first_start
    FROM task_campaign_state s
    JOIN tasks t ON t.id = s.task_id
    WHERE t.deleted_at IS NULL
      AND t.engagement_mode = 'bounty'
      AND t.first_run_at IS NOT NULL
    GROUP BY s.campaign_id
)
INSERT INTO campaign_budget_state(campaign_id, clock_started_at)
SELECT campaign_id, first_start FROM earliest
ON CONFLICT (campaign_id) DO UPDATE
SET clock_started_at = COALESCE(campaign_budget_state.clock_started_at, EXCLUDED.clock_started_at),
    updated_at       = CASE
        WHEN campaign_budget_state.clock_started_at IS NULL THEN now()
        ELSE campaign_budget_state.updated_at
    END`)
	return err
}

// BudgetUsageForCampaign returns the campaign's shared budget limits, live
// counters, and remaining allowance sourced exclusively from campaigns and
// campaign_budget_state (never llm_usage).
func (d *DB) BudgetUsageForCampaign(ctx context.Context, campaignID int64) (*CampaignBudgetSnapshot, error) {
	if campaignID <= 0 {
		return nil, notFoundErr("campaign not found")
	}
	var (
		status         string
		budgetRaw      []byte
		clockStartedAt sql.NullTime
		tokRes         int64
		tokCons        int64
		costRes        float64
		costCons       float64
	)
	err := d.QueryRowContext(ctx, `
SELECT c.status, c.budget,
       cbs.clock_started_at,
       COALESCE(cbs.tokens_reserved, 0), COALESCE(cbs.tokens_consumed, 0),
       COALESCE(cbs.cost_reserved, 0)::double precision, COALESCE(cbs.cost_consumed, 0)::double precision
FROM campaigns c
LEFT JOIN campaign_budget_state cbs ON cbs.campaign_id = c.id
WHERE c.id = $1`, campaignID).Scan(
		&status, &budgetRaw, &clockStartedAt,
		&tokRes, &tokCons, &costRes, &costCons,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, notFoundErr("campaign not found")
	}
	if err != nil {
		return nil, err
	}
	var budget Budget
	if err := json.Unmarshal(budgetRaw, &budget); err != nil {
		return nil, fmt.Errorf("decode campaign.budget: %w", err)
	}
	now := time.Now().UTC()
	snap := &CampaignBudgetSnapshot{
		CampaignID:     campaignID,
		Status:         status,
		Budget:         budget,
		TokensConsumed: tokCons,
		TokensReserved: tokRes,
		CostConsumed:   costCons,
		CostReserved:   costRes,
	}
	if clockStartedAt.Valid {
		t := clockStartedAt.Time.UTC()
		snap.ClockStartedAt = &t
		snap.TimeElapsedSeconds = ElapsedSeconds(&t, nil, nil, now)
	}
	snap.TimeRemainingSeconds = RemainingInt64(budget.TimeSeconds, snap.TimeElapsedSeconds)
	snap.TokensRemaining = RemainingInt64(budget.MaxTokens, tokCons+tokRes)
	snap.CostRemaining = RemainingFloat64(budget.MaxCostUSD, costCons+costRes)
	return snap, nil
}

// BudgetUsageForTask returns one bounty task's effective budget caps, live
// counters, and remaining allowance sourced exclusively from tasks and
// task_campaign_state (never llm_usage).
func (d *DB) BudgetUsageForTask(ctx context.Context, taskID int64) (*TaskBudgetSnapshot, error) {
	if taskID <= 0 {
		return nil, notFoundErr("task campaign state not found")
	}
	var (
		campID       int64
		status       string
		firstRunAt   sql.NullTime
		deadlineAt   sql.NullTime
		completedAt  sql.NullTime
		effBudgetRaw []byte
		tokRes       int64
		tokCons      int64
		costRes      float64
		costCons     float64
		stopReason   string
		stoppedAt    sql.NullTime
	)
	err := d.QueryRowContext(ctx, `
SELECT s.campaign_id, t.status, t.first_run_at, t.deadline_at, t.completed_at,
       s.effective_budget,
       s.tokens_reserved, s.tokens_consumed,
       s.cost_reserved::double precision, s.cost_consumed::double precision,
       s.stop_reason, s.stopped_at
FROM task_campaign_state s
JOIN tasks t ON t.id = s.task_id
WHERE s.task_id = $1 AND t.deleted_at IS NULL`, taskID).Scan(
		&campID, &status, &firstRunAt, &deadlineAt, &completedAt,
		&effBudgetRaw, &tokRes, &tokCons, &costRes, &costCons,
		&stopReason, &stoppedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, notFoundErr("task campaign state not found")
	}
	if err != nil {
		return nil, err
	}
	var effBudget TaskBudget
	if len(effBudgetRaw) > 0 {
		if err := json.Unmarshal(effBudgetRaw, &effBudget); err != nil {
			return nil, fmt.Errorf("decode task_campaign_state.effective_budget: %w", err)
		}
	}
	now := time.Now().UTC()
	snap := &TaskBudgetSnapshot{
		TaskID:          taskID,
		CampaignID:      campID,
		Status:          status,
		EffectiveBudget: effBudget,
		TokensConsumed:  tokCons,
		TokensReserved:  tokRes,
		CostConsumed:    costCons,
		CostReserved:    costRes,
		StopReason:      stopReason,
	}
	if firstRunAt.Valid {
		t := firstRunAt.Time.UTC()
		snap.FirstRunAt = &t
	}
	if deadlineAt.Valid {
		t := deadlineAt.Time.UTC()
		snap.DeadlineAt = &t
	}
	var completedPtr *time.Time
	if completedAt.Valid {
		t := completedAt.Time.UTC()
		completedPtr = &t
	}
	if stoppedAt.Valid {
		t := stoppedAt.Time.UTC()
		snap.StoppedAt = &t
	}
	snap.TimeElapsedSeconds = ElapsedSeconds(snap.FirstRunAt, snap.StoppedAt, completedPtr, now)
	snap.TimeRemainingSeconds = RemainingInt64(effBudget.TimeSeconds, snap.TimeElapsedSeconds)
	snap.TokensRemaining = RemainingInt64(effBudget.MaxTokens, tokCons+tokRes)
	snap.CostRemaining = RemainingFloat64(effBudget.MaxCostUSD, costCons+costRes)
	return snap, nil
}

// ListActiveBountyTasksForEval returns all live, non-terminal, non-paused,
// non-queued bounty tasks that have started (first_run_at IS NOT NULL) and do
// not yet have a stop_reason, joined with their campaign budget pool.
func (d *DB) ListActiveBountyTasksForEval(ctx context.Context) ([]ActiveBountyEvalRow, error) {
	return d.queryBountyTasksForEval(ctx, nil, nil)
}

// ListActiveBountyTasksForCampaignEval returns all live, non-terminal,
// non-paused, non-queued, started bounty tasks linked to campaignID.
func (d *DB) ListActiveBountyTasksForCampaignEval(ctx context.Context, campaignID int64) ([]ActiveBountyEvalRow, error) {
	if campaignID <= 0 {
		return nil, validationErr("campaign_id must be > 0")
	}
	return d.queryBountyTasksForEval(ctx, &campaignID, nil)
}

// GetBountyTaskForEval returns the evaluator snapshot for one live,
// non-terminal, non-paused, non-queued bounty task (nil if not eligible).
func (d *DB) GetBountyTaskForEval(ctx context.Context, taskID int64) (*ActiveBountyEvalRow, error) {
	if taskID <= 0 {
		return nil, nil
	}
	rows, err := d.queryBountyTasksForEval(ctx, nil, &taskID)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return &rows[0], nil
}

func (d *DB) queryBountyTasksForEval(ctx context.Context, campaignID, taskID *int64) ([]ActiveBountyEvalRow, error) {
	where := `
WHERE t.deleted_at IS NULL
  AND t.engagement_mode = 'bounty'
  AND t.status NOT IN ('done', 'failed', 'timeout')
  AND t.first_run_at IS NOT NULL
  AND t.queued = false
  AND t.paused = false
  AND s.stop_reason = ''`
	var args []any
	if campaignID != nil {
		args = append(args, *campaignID)
		where += fmt.Sprintf(" AND s.campaign_id = $%d", len(args))
	}
	if taskID != nil {
		args = append(args, *taskID)
		where += fmt.Sprintf(" AND t.id = $%d", len(args))
	}

	rows, err := d.QueryContext(ctx, `
SELECT t.id, t.exploration_id, t.status, t.paused, t.queued,
       COALESCE(t.timeout_seconds, 0), t.first_run_at, t.deadline_at,
       s.campaign_id, s.effective_budget, s.effective_stagnation,
       s.tokens_reserved, s.tokens_consumed,
       s.cost_reserved::double precision, s.cost_consumed::double precision,
       s.last_progress_at, s.stop_reason,
       c.budget,
       cbs.clock_started_at,
       COALESCE(cbs.tokens_reserved, 0), COALESCE(cbs.tokens_consumed, 0),
       COALESCE(cbs.cost_reserved, 0)::double precision, COALESCE(cbs.cost_consumed, 0)::double precision,
       (SELECT count(*) FROM exploration_nodes n
         WHERE n.exploration_id = t.exploration_id
           AND n.kind = 'intent'
           AND n.state IN ('open','running')) AS active_intents
FROM tasks t
JOIN task_campaign_state s ON s.task_id = t.id
JOIN campaigns c ON c.id = s.campaign_id
LEFT JOIN campaign_budget_state cbs ON cbs.campaign_id = c.id`+where+`
ORDER BY s.campaign_id ASC, t.id ASC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]ActiveBountyEvalRow, 0)
	for rows.Next() {
		var (
			r              ActiveBountyEvalRow
			firstRunAt     sql.NullTime
			deadlineAt     sql.NullTime
			effBudgetRaw   []byte
			effStagRaw     []byte
			lastProgressAt sql.NullTime
			campBudgetRaw  []byte
			clockStartedAt sql.NullTime
		)
		if err := rows.Scan(
			&r.TaskID, &r.ExplorationID, &r.TaskStatus, &r.Paused, &r.Queued,
			&r.TimeoutSeconds, &firstRunAt, &deadlineAt,
			&r.CampaignID, &effBudgetRaw, &effStagRaw,
			&r.TaskTokensReserved, &r.TaskTokensConsumed,
			&r.TaskCostReserved, &r.TaskCostConsumed,
			&lastProgressAt, &r.StopReason,
			&campBudgetRaw,
			&clockStartedAt,
			&r.CampaignTokensReserved, &r.CampaignTokensConsumed,
			&r.CampaignCostReserved, &r.CampaignCostConsumed,
			&r.ActiveIntents,
		); err != nil {
			return nil, err
		}
		if firstRunAt.Valid {
			t := firstRunAt.Time.UTC()
			r.FirstRunAt = &t
		}
		if deadlineAt.Valid {
			t := deadlineAt.Time.UTC()
			r.DeadlineAt = &t
		}
		if lastProgressAt.Valid {
			t := lastProgressAt.Time.UTC()
			r.LastProgressAt = &t
		}
		if clockStartedAt.Valid {
			t := clockStartedAt.Time.UTC()
			r.ClockStartedAt = &t
		}
		if len(effBudgetRaw) > 0 {
			if err := json.Unmarshal(effBudgetRaw, &r.EffectiveBudget); err != nil {
				return nil, fmt.Errorf("decode task %d effective_budget: %w", r.TaskID, err)
			}
		}
		if len(effStagRaw) > 0 {
			if err := json.Unmarshal(effStagRaw, &r.EffectiveStagnation); err != nil {
				return nil, fmt.Errorf("decode task %d effective_stagnation: %w", r.TaskID, err)
			}
		}
		if len(campBudgetRaw) > 0 {
			if err := json.Unmarshal(campBudgetRaw, &r.CampaignBudget); err != nil {
				return nil, fmt.Errorf("decode campaign %d budget: %w", r.CampaignID, err)
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// StopTaskCampaignTx atomically performs the first-winner CAS stop for a single
// bounty task inside an existing transaction:
//  1. sets task_campaign_state.stop_reason (WHERE stop_reason = ”) + stopped_at,
//  2. sets tasks.status = 'done' + completed_at (only if not already terminal),
//  3. appends an audit row to task_campaign_stops.
//
// Idempotent: returns won=false (nil error) if another stop reason or terminal
// state (such as legacy timeout) already won.
func StopTaskCampaignTx(ctx context.Context, tx *sql.Tx, taskID int64, reason string, detail map[string]any) (won bool, campaignID int64, stoppedAt time.Time, err error) {
	if taskID <= 0 {
		return false, 0, time.Time{}, validationErr("task_id must be > 0")
	}
	if !IsValidStopReason(reason) {
		return false, 0, time.Time{}, validationErr("invalid stop_reason %q", reason)
	}
	// Peek campaign_id first so locks always follow campaigns -> task_campaign_state -> tasks.
	if err := tx.QueryRowContext(ctx, `SELECT campaign_id FROM task_campaign_state WHERE task_id = $1`, taskID).Scan(&campaignID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, 0, time.Time{}, nil
		}
		return false, 0, time.Time{}, err
	}
	var dummy int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM campaigns WHERE id = $1 FOR SHARE`, campaignID).Scan(&dummy); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, 0, time.Time{}, nil
		}
		return false, 0, time.Time{}, err
	}
	if reason == StopReasonStagnated {
		// Stagnation must never stop a task that still has open/running intents.
		// Re-check inside the same transaction as the first-winner stop CAS.
		var active int64
		if err := tx.QueryRowContext(ctx, `
SELECT count(*)
FROM tasks t
JOIN exploration_nodes n ON n.exploration_id = t.exploration_id
WHERE t.id = $1
  AND n.kind = 'intent'
  AND n.state IN ('open','running')`, taskID).Scan(&active); err != nil {
			return false, 0, time.Time{}, err
		}
		if active > 0 {
			return false, campaignID, time.Time{}, nil
		}
	}
	return stopTaskCampaignLockedTx(ctx, tx, campaignID, taskID, reason, detail)
}

func stopTaskCampaignLockedTx(ctx context.Context, tx *sql.Tx, campaignID, taskID int64, reason string, detail map[string]any) (won bool, outCampaignID int64, stoppedAt time.Time, err error) {
	var (
		actualCampID int64
		curReason    string
	)
	if err := tx.QueryRowContext(ctx, `
SELECT campaign_id, stop_reason
FROM task_campaign_state
WHERE task_id = $1
FOR UPDATE`, taskID).Scan(&actualCampID, &curReason); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, 0, time.Time{}, nil
		}
		return false, 0, time.Time{}, err
	}
	if curReason != "" {
		return false, actualCampID, time.Time{}, nil
	}

	var (
		status    string
		deletedAt sql.NullTime
	)
	if err := tx.QueryRowContext(ctx, `
SELECT status, deleted_at
FROM tasks
WHERE id = $1
FOR UPDATE`, taskID).Scan(&status, &deletedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, actualCampID, time.Time{}, nil
		}
		return false, actualCampID, time.Time{}, err
	}
	if deletedAt.Valid || IsTerminal(status) {
		return false, actualCampID, time.Time{}, nil
	}

	if err := tx.QueryRowContext(ctx, `
UPDATE task_campaign_state
SET stop_reason = $2,
    stopped_at  = now(),
    updated_at  = now()
WHERE task_id = $1 AND stop_reason = ''
RETURNING stopped_at`, taskID, reason).Scan(&stoppedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, actualCampID, time.Time{}, nil
		}
		return false, actualCampID, time.Time{}, err
	}

	res, err := tx.ExecContext(ctx, `
UPDATE tasks
SET status       = 'done',
    completed_at = COALESCE(completed_at, $2)
WHERE id = $1
  AND deleted_at IS NULL
  AND status NOT IN ('done', 'failed', 'timeout')`, taskID, stoppedAt)
	if err != nil {
		return false, actualCampID, time.Time{}, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return false, actualCampID, time.Time{}, nil
	}

	detailJSON := []byte(`{}`)
	if len(detail) > 0 {
		if b, mErr := json.Marshal(detail); mErr == nil {
			detailJSON = b
		}
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO task_campaign_stops(task_id, stop_reason, stopped_at, detail)
VALUES ($1, $2, $3, $4::jsonb)`,
		taskID, reason, stoppedAt, string(detailJSON),
	); err != nil {
		return false, actualCampID, time.Time{}, err
	}

	return true, actualCampID, stoppedAt.UTC(), nil
}

// StopTaskCampaign opens a transaction and executes StopTaskCampaignTx.
func (d *DB) StopTaskCampaign(ctx context.Context, taskID int64, reason string, detail map[string]any) (won bool, campaignID int64, stoppedAt time.Time, err error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, 0, time.Time{}, err
	}
	defer tx.Rollback() //nolint:errcheck

	won, campaignID, stoppedAt, err = StopTaskCampaignTx(ctx, tx, taskID, reason, detail)
	if err != nil || !won {
		return false, campaignID, time.Time{}, err
	}
	if err := tx.Commit(); err != nil {
		return false, campaignID, time.Time{}, err
	}
	return true, campaignID, stoppedAt, nil
}

// StopCampaignActiveTasks atomically stops all active (non-deleted,
// non-terminal, non-paused, non-queued, started) bounty tasks linked to
// campaignID using first-winner CAS semantics, returning the stopped task IDs.
func (d *DB) StopCampaignActiveTasks(ctx context.Context, campaignID int64, reason string, detail map[string]any) ([]int64, error) {
	if campaignID <= 0 {
		return nil, validationErr("campaign_id must be > 0")
	}
	if !IsValidStopReason(reason) {
		return nil, validationErr("invalid stop_reason %q", reason)
	}

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	// Fixed lock order: campaigns -> campaign_budget_state -> tasks (ordered by id ASC).
	var dummy int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM campaigns WHERE id = $1 FOR SHARE`, campaignID).Scan(&dummy); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, notFoundErr("campaign not found")
		}
		return nil, err
	}
	var cbsDummy int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM campaign_budget_state WHERE campaign_id = $1 FOR SHARE`, campaignID).Scan(&cbsDummy); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	rows, err := tx.QueryContext(ctx, `
SELECT t.id
FROM tasks t
JOIN task_campaign_state s ON s.task_id = t.id
WHERE s.campaign_id = $1
  AND t.deleted_at IS NULL
  AND t.engagement_mode = 'bounty'
  AND t.status NOT IN ('done', 'failed', 'timeout')
  AND t.first_run_at IS NOT NULL
  AND t.queued = false
  AND t.paused = false
  AND s.stop_reason = ''
ORDER BY t.id ASC`, campaignID)
	if err != nil {
		return nil, err
	}
	var taskIDs []int64
	for rows.Next() {
		var tid int64
		if err := rows.Scan(&tid); err != nil {
			rows.Close()
			return nil, err
		}
		taskIDs = append(taskIDs, tid)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	stopped := make([]int64, 0, len(taskIDs))
	for _, tid := range taskIDs {
		won, _, _, err := stopTaskCampaignLockedTx(ctx, tx, campaignID, tid, reason, detail)
		if err != nil {
			return nil, err
		}
		if won {
			stopped = append(stopped, tid)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return stopped, nil
}

// StopRunningIntentsForTask marks any running intent nodes belonging to taskID
// as 'stopped' so no stopped/terminal task leaves phantom running intents.
func (d *DB) StopRunningIntentsForTask(ctx context.Context, taskID int64) (int64, error) {
	if taskID <= 0 {
		return 0, nil
	}
	res, err := d.ExecContext(ctx, `
UPDATE exploration_nodes n
SET state           = 'stopped',
    blocked_reason  = NULL,
    content_version = content_version + 1,
    completed_at    = now()
FROM tasks t
WHERE t.id = $1
  AND n.exploration_id = t.exploration_id
  AND n.kind = 'intent'
  AND n.state = 'running'`, taskID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// StopRunningIntentsForTerminalTasks normalizes any leftover 'running' intents
// belonging to terminal or campaign-stopped tasks to 'stopped' on boot recovery.
func (d *DB) StopRunningIntentsForTerminalTasks(ctx context.Context) (int64, error) {
	res, err := d.ExecContext(ctx, `
UPDATE exploration_nodes n
SET state           = 'stopped',
    blocked_reason  = NULL,
    content_version = content_version + 1,
    completed_at    = now()
FROM tasks t
LEFT JOIN task_campaign_state s ON s.task_id = t.id
WHERE n.exploration_id = t.exploration_id
  AND n.kind = 'intent'
  AND n.state = 'running'
  AND (t.status IN ('done', 'failed', 'timeout') OR COALESCE(s.stop_reason, '') <> '')`)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}
