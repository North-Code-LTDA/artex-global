package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"strings"
	"time"
)

// TaskCampaignResumeInput is the payload accepted by the bounty resume flow.
// Increments are positive amounts added to existing hard caps; zero/omitted
// dimensions are unchanged. Pricing is never changed on resume.
type TaskCampaignResumeInput struct {
	AdditionalTaskBudget     *TaskBudgetPatch `json:"additional_task_budget,omitempty"`
	AdditionalCampaignBudget *TaskBudgetPatch `json:"additional_campaign_budget,omitempty"`
	Hint                     string           `json:"hint,omitempty"`
	ResetStagnation          bool             `json:"reset_stagnation,omitempty"`
}

func validateResumeIncrement(p *TaskBudgetPatch, label string) error {
	if p == nil {
		return nil
	}
	if p.TimeSeconds != nil && *p.TimeSeconds < 0 {
		return validationErr("%s.time_seconds must be >= 0", label)
	}
	if p.MaxTokens != nil && *p.MaxTokens < 0 {
		return validationErr("%s.max_tokens must be >= 0", label)
	}
	if p.MaxCostUSD != nil && (math.IsNaN(*p.MaxCostUSD) || math.IsInf(*p.MaxCostUSD, 0) || *p.MaxCostUSD < 0) {
		return validationErr("%s.max_cost_usd must be a finite number >= 0", label)
	}
	return nil
}

func incrementHasPositive(p *TaskBudgetPatch) bool {
	if p == nil {
		return false
	}
	if p.TimeSeconds != nil && *p.TimeSeconds > 0 {
		return true
	}
	if p.MaxTokens != nil && *p.MaxTokens > 0 {
		return true
	}
	if p.MaxCostUSD != nil && *p.MaxCostUSD > 0 {
		return true
	}
	return false
}

func addInt64Increment(base int64, inc *int64) (int64, error) {
	if inc == nil || *inc <= 0 || base <= 0 {
		return base, nil
	}
	if base > math.MaxInt64-*inc {
		return 0, validationErr("budget increment overflows")
	}
	return base + *inc, nil
}

func addFloatIncrement(base float64, inc *float64) (float64, error) {
	if inc == nil || *inc <= 0 || base <= 0 {
		return base, nil
	}
	out := base + *inc
	if math.IsInf(out, 0) || math.IsNaN(out) {
		return 0, validationErr("budget increment overflows")
	}
	return out, nil
}

func remainingTimeOK(limitSeconds int64, startedAt *time.Time, now time.Time) bool {
	if limitSeconds <= 0 {
		return true // unlimited
	}
	if startedAt == nil {
		return false
	}
	deadline := startedAt.Add(time.Duration(limitSeconds) * time.Second)
	return now.Before(deadline)
}

func remainingTokensOK(limit int64, consumed, reserved int64) bool {
	if limit <= 0 {
		return true
	}
	return limit-consumed-reserved > 0
}

func remainingCostOK(limit float64, consumed, reserved float64) bool {
	if limit <= 0 {
		return true
	}
	return limit-consumed-reserved > 1e-9
}

// resumeBudgetSatisfied verifies that after applying increments the stopped
// dimension actually has remaining balance (or a valid stagnation resume
// action). This prevents a resume that would immediately stop again.
func resumeBudgetSatisfied(
	stopReason string,
	taskBudget TaskBudget,
	firstRunAt *time.Time,
	taskTokConsumed, taskTokReserved int64,
	taskCostConsumed, taskCostReserved float64,
	campBudget Budget,
	clockStartedAt *time.Time,
	campTokConsumed, campTokReserved int64,
	campCostConsumed, campCostReserved float64,
	hint string,
	resetStagnation bool,
	now time.Time,
) error {
	switch stopReason {
	case StopReasonBudgetTimeExhausted:
		if !remainingTimeOK(taskBudget.TimeSeconds, firstRunAt, now) {
			return validationErr("additional task time budget does not restore a positive remaining time")
		}
	case StopReasonBudgetTokensExhausted:
		if !remainingTokensOK(taskBudget.MaxTokens, taskTokConsumed, taskTokReserved) {
			return validationErr("additional task token budget does not restore a positive remaining token balance")
		}
	case StopReasonBudgetCostExhausted:
		if !remainingCostOK(taskBudget.MaxCostUSD, taskCostConsumed, taskCostReserved) {
			return validationErr("additional task cost budget does not restore a positive remaining cost balance")
		}
	case StopReasonCampaignBudgetTimeExhausted:
		if !remainingTimeOK(campBudget.TimeSeconds, clockStartedAt, now) {
			return validationErr("additional campaign time budget does not restore a positive remaining campaign time")
		}
	case StopReasonCampaignBudgetTokensExhausted:
		if !remainingTokensOK(campBudget.MaxTokens, campTokConsumed, campTokReserved) {
			return validationErr("additional campaign token budget does not restore a positive remaining campaign balance")
		}
	case StopReasonCampaignBudgetCostExhausted:
		if !remainingCostOK(campBudget.MaxCostUSD, campCostConsumed, campCostReserved) {
			return validationErr("additional campaign cost budget does not restore a positive remaining campaign balance")
		}
	case StopReasonStagnated:
		if strings.TrimSpace(hint) == "" && !resetStagnation {
			return validationErr("resuming a stagnated task requires a hint or reset_stagnation=true")
		}
	default:
		return validationErr("task stop_reason %q cannot be resumed via campaign resume", stopReason)
	}
	return nil
}

// ResumeTaskCampaign atomically resumes a stopped bounty task, applying
// optional task/campaign budget increments, appending a hint to the task graph,
// resetting the stagnation window, closing the open stop-history row, and
// moving tasks.status done -> running. The caller must wake/admit the task
// runtime after commit.
func (d *DB) ResumeTaskCampaign(ctx context.Context, taskID int64, in TaskCampaignResumeInput) (*Task, error) {
	if taskID <= 0 {
		return nil, validationErr("task_id must be > 0")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateResumeIncrement(in.AdditionalTaskBudget, "additional_task_budget"); err != nil {
		return nil, err
	}
	if err := validateResumeIncrement(in.AdditionalCampaignBudget, "additional_campaign_budget"); err != nil {
		return nil, err
	}
	hint := strings.TrimSpace(in.Hint)
	if len([]rune(hint)) > 8000 {
		return nil, validationErr("hint is too long")
	}
	if hint == "" && !in.ResetStagnation &&
		!incrementHasPositive(in.AdditionalTaskBudget) &&
		!incrementHasPositive(in.AdditionalCampaignBudget) {
		return nil, validationErr("at least one of additional_task_budget, additional_campaign_budget, hint, or reset_stagnation is required")
	}

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	// Global lock order (must match reserve/settle/stop): campaigns -> programs
	// -> campaign_budget_state -> task_campaign_state -> tasks. Start with an
	// unlocked identity read to discover campaign_id, then lock in that order and
	// revalidate the task row last.
	var (
		initialCampaignID sql.NullInt64
		initialMode       string
		initialDeletedAt  sql.NullTime
	)
	if err := tx.QueryRowContext(ctx, `
SELECT campaign_id, engagement_mode, deleted_at
FROM tasks
WHERE id = $1`, taskID).Scan(&initialCampaignID, &initialMode, &initialDeletedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, notFoundErr("task not found")
		}
		return nil, err
	}
	if initialDeletedAt.Valid {
		return nil, notFoundErr("task not found")
	}
	if initialMode != EngagementModeBounty || !initialCampaignID.Valid {
		return nil, validationErr("only bounty tasks linked to a campaign can be resumed via campaign resume")
	}
	campaignID := initialCampaignID.Int64

	var (
		campStatus    string
		progStatus    string
		campBudgetRaw []byte
	)
	if err := tx.QueryRowContext(ctx, `
SELECT c.status, p.status, c.budget
FROM campaigns c
JOIN programs p ON p.id = c.program_id
WHERE c.id = $1
FOR UPDATE OF c, p`, campaignID).Scan(&campStatus, &progStatus, &campBudgetRaw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, notFoundErr("campaign not found")
		}
		return nil, err
	}
	if campStatus != "active" || progStatus != "active" {
		return nil, conflictErr("campaign and program must be active to resume a bounty task")
	}

	var (
		clockStarted sql.NullTime
		campTokRes   int64
		campTokCons  int64
		campCostRes  float64
		campCostCons float64
	)
	if err := tx.QueryRowContext(ctx, `
SELECT clock_started_at,
       COALESCE(tokens_reserved, 0), COALESCE(tokens_consumed, 0),
       COALESCE(cost_reserved, 0)::double precision, COALESCE(cost_consumed, 0)::double precision
FROM campaign_budget_state
WHERE campaign_id = $1
FOR UPDATE`, campaignID).Scan(&clockStarted, &campTokRes, &campTokCons, &campCostRes, &campCostCons); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, conflictErr("campaign budget state missing")
		}
		return nil, err
	}

	var (
		stateStopReason string
		stoppedAt       sql.NullTime
		effBudgetRaw    []byte
		effStagRaw      []byte
		taskTokRes      int64
		taskTokCons     int64
		taskCostRes     float64
		taskCostCons    float64
		lastProgAt      sql.NullTime
	)
	if err := tx.QueryRowContext(ctx, `
SELECT stop_reason, stopped_at, effective_budget, effective_stagnation,
       tokens_reserved, tokens_consumed,
       cost_reserved::double precision, cost_consumed::double precision,
       last_progress_at
FROM task_campaign_state
WHERE task_id = $1
FOR UPDATE`, taskID).Scan(&stateStopReason, &stoppedAt, &effBudgetRaw, &effStagRaw,
		&taskTokRes, &taskTokCons, &taskCostRes, &taskCostCons, &lastProgAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, conflictErr("campaign state missing for task")
		}
		return nil, err
	}

	var (
		expID         int64
		mode          string
		campaignIDPtr sql.NullInt64
		status        string
		firstRunAt    sql.NullTime
		deletedAt     sql.NullTime
	)
	if err := tx.QueryRowContext(ctx, `
SELECT exploration_id, engagement_mode, campaign_id, status, first_run_at, deleted_at
FROM tasks
WHERE id = $1
FOR UPDATE`, taskID).Scan(&expID, &mode, &campaignIDPtr, &status, &firstRunAt, &deletedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, notFoundErr("task not found")
		}
		return nil, err
	}
	if deletedAt.Valid {
		return nil, notFoundErr("task not found")
	}
	if mode != EngagementModeBounty || !campaignIDPtr.Valid || campaignIDPtr.Int64 != campaignID {
		return nil, conflictErr("task campaign/mode changed concurrently; reload and retry resume")
	}
	if status != "done" {
		return nil, conflictErr("task is not stopped (status=%s)", status)
	}
	if stateStopReason == "" || !stoppedAt.Valid {
		return nil, conflictErr("task is not stopped by campaign/budget")
	}

	var campBudget Budget
	if err := json.Unmarshal(campBudgetRaw, &campBudget); err != nil {
		return nil, fmt.Errorf("decode campaign budget: %w", err)
	}

	var taskBudget TaskBudget
	if err := json.Unmarshal(effBudgetRaw, &taskBudget); err != nil {
		return nil, fmt.Errorf("decode effective budget: %w", err)
	}
	var effStag Stagnation
	if err := json.Unmarshal(effStagRaw, &effStag); err != nil {
		return nil, fmt.Errorf("decode effective stagnation: %w", err)
	}

	// Apply task-level increments to existing positive caps. Unlimited (0) stays
	// unlimited; provided increments are already validated >= 0.
	taskBudgetChanged := false
	if p := in.AdditionalTaskBudget; p != nil {
		if p.TimeSeconds != nil && *p.TimeSeconds > 0 && taskBudget.TimeSeconds > 0 {
			v, err := addInt64Increment(taskBudget.TimeSeconds, p.TimeSeconds)
			if err != nil {
				return nil, err
			}
			taskBudget.TimeSeconds = v
			taskBudgetChanged = true
		}
		if p.MaxTokens != nil && *p.MaxTokens > 0 && taskBudget.MaxTokens > 0 {
			v, err := addInt64Increment(taskBudget.MaxTokens, p.MaxTokens)
			if err != nil {
				return nil, err
			}
			taskBudget.MaxTokens = v
			taskBudgetChanged = true
		}
		if p.MaxCostUSD != nil && *p.MaxCostUSD > 0 && taskBudget.MaxCostUSD > 0 {
			v, err := addFloatIncrement(taskBudget.MaxCostUSD, p.MaxCostUSD)
			if err != nil {
				return nil, err
			}
			taskBudget.MaxCostUSD = v
			taskBudgetChanged = true
		}
	}
	if err := ValidateTaskBudget(taskBudget); err != nil {
		return nil, err
	}

	campBudgetChanged := false
	if p := in.AdditionalCampaignBudget; p != nil {
		if p.TimeSeconds != nil && *p.TimeSeconds > 0 && campBudget.TimeSeconds > 0 {
			v, err := addInt64Increment(campBudget.TimeSeconds, p.TimeSeconds)
			if err != nil {
				return nil, err
			}
			campBudget.TimeSeconds = v
			campBudgetChanged = true
		}
		if p.MaxTokens != nil && *p.MaxTokens > 0 && campBudget.MaxTokens > 0 {
			v, err := addInt64Increment(campBudget.MaxTokens, p.MaxTokens)
			if err != nil {
				return nil, err
			}
			campBudget.MaxTokens = v
			campBudgetChanged = true
		}
		if p.MaxCostUSD != nil && *p.MaxCostUSD > 0 && campBudget.MaxCostUSD > 0 {
			v, err := addFloatIncrement(campBudget.MaxCostUSD, p.MaxCostUSD)
			if err != nil {
				return nil, err
			}
			campBudget.MaxCostUSD = v
			campBudgetChanged = true
		}
	}
	if campBudgetChanged {
		if err := ValidateCampaignBudget(campBudget); err != nil {
			return nil, err
		}
	}

	now := time.Now().UTC()
	var firstRunPtr *time.Time
	if firstRunAt.Valid {
		t := firstRunAt.Time.UTC()
		firstRunPtr = &t
	}
	var clockPtr *time.Time
	if clockStarted.Valid {
		t := clockStarted.Time.UTC()
		clockPtr = &t
	}
	if err := resumeBudgetSatisfied(
		stateStopReason,
		taskBudget, firstRunPtr, taskTokCons, taskTokRes, taskCostCons, taskCostRes,
		campBudget, clockPtr, campTokCons, campTokRes, campCostCons, campCostRes,
		hint, in.ResetStagnation, now,
	); err != nil {
		return nil, err
	}

	if campBudgetChanged {
		raw, err := json.Marshal(campBudget)
		if err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE campaigns SET budget = $2::jsonb, updated_at = now() WHERE id = $1`, campaignID, string(raw)); err != nil {
			return nil, err
		}
	}
	if taskBudgetChanged {
		raw, err := json.Marshal(taskBudget)
		if err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE task_campaign_state SET effective_budget = $2::jsonb WHERE task_id = $1`, taskID, string(raw)); err != nil {
			return nil, err
		}
	}

	if hint != "" {
		payload, _ := json.Marshal(map[string]any{"text": hint})
		if _, err := tx.ExecContext(ctx, `
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, 'hint', $2, 0, 'active', 'human')`, expID, string(payload)); err != nil {
			return nil, err
		}
	}

	note := map[string]any{}
	if in.AdditionalTaskBudget != nil {
		note["additional_task_budget"] = in.AdditionalTaskBudget
	}
	if in.AdditionalCampaignBudget != nil {
		note["additional_campaign_budget"] = in.AdditionalCampaignBudget
	}
	if hint != "" {
		note["hint"] = hint
	}
	if in.ResetStagnation {
		note["reset_stagnation"] = true
	}
	noteRaw, _ := json.Marshal(note)
	if _, err := tx.ExecContext(ctx, `
UPDATE task_campaign_stops
SET resumed_at = now(),
    resume_note = $2::jsonb
WHERE id = (
    SELECT id FROM task_campaign_stops
    WHERE task_id = $1 AND resumed_at IS NULL
    ORDER BY id DESC
    LIMIT 1
)`, taskID, string(noteRaw)); err != nil {
		return nil, err
	}

	if _, err := tx.ExecContext(ctx, `
UPDATE task_campaign_state
SET stop_reason = '',
    stopped_at = NULL,
    last_progress_at = now(),
    updated_at = now()
WHERE task_id = $1`, taskID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE tasks
SET status = 'running',
    paused = false,
    queued = false,
    queued_at = NULL,
    queue_mode = '',
    completed_at = NULL
WHERE id = $1 AND deleted_at IS NULL`, taskID); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	log.Printf("[campaign-resume] task_id=%d campaign_id=%d mode=bounty stop_reason=%s task_budget_changed=%v campaign_budget_changed=%v hint=%v reset_stagnation=%v",
		taskID, campaignID, stateStopReason, taskBudgetChanged, campBudgetChanged, hint != "", in.ResetStagnation)
	return d.GetTask(taskID)
}
