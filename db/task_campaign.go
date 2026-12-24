package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Stop reasons recorded in task_campaign_state.stop_reason and task_campaign_stops.
const (
	StopReasonBudgetTimeExhausted           = "budget_time_exhausted"
	StopReasonBudgetTokensExhausted         = "budget_tokens_exhausted"
	StopReasonBudgetCostExhausted           = "budget_cost_exhausted"
	StopReasonStagnated                     = "stagnated"
	StopReasonCampaignBudgetTimeExhausted   = "campaign_budget_time_exhausted"
	StopReasonCampaignBudgetTokensExhausted = "campaign_budget_tokens_exhausted"
	StopReasonCampaignBudgetCostExhausted   = "campaign_budget_cost_exhausted"
)

// egressToolUsageFilter matches tool_usage rows for tools that may issue
// network requests. 1 Bash pode gerar N requisições; P1 real fará medição
// determinística de requisições HTTP no proxy. Never used as a hard budget or
// stop condition.
const egressToolUsageFilter = `(LOWER(tu.tool_key) IN ('bash', 'webfetch', 'web_fetch', 'web_search', 'websearch', 'http_request') OR LOWER(tu.tool_key) LIKE 'mcp%')`

// TaskBudgetCaps is an alias for TaskBudgetPatch representing partial per-task
// hard budget cap overrides (nil = inherit campaign default; explicit 0 = remove
// task-level cap on that dimension while campaign pool still applies).
type TaskBudgetCaps = TaskBudgetPatch

// TaskCampaignState mirrors one row in task_campaign_state (only created for
// tasks running in engagement_mode='bounty').
type TaskCampaignState struct {
	TaskID              int64           `json:"task_id"`
	ProgramID           int64           `json:"program_id"`
	CampaignID          int64           `json:"campaign_id"`
	PolicyID            int64           `json:"policy_id"`
	PolicySnapshot      Policy          `json:"policy_snapshot"`
	EffectiveBudget     TaskBudget      `json:"effective_budget"`
	EffectiveStagnation Stagnation      `json:"effective_stagnation"`
	BudgetOverride      TaskBudgetPatch `json:"budget_override"`
	StagnationOverride  StagnationPatch `json:"stagnation_override"`
	TokensReserved      int64           `json:"tokens_reserved"`
	TokensConsumed      int64           `json:"tokens_consumed"`
	CostReserved        float64         `json:"cost_reserved"`
	CostConsumed        float64         `json:"cost_consumed"`
	LastProgressAt      *time.Time      `json:"last_progress_at,omitempty"`
	StopReason          string          `json:"stop_reason"`
	StoppedAt           *time.Time      `json:"stopped_at,omitempty"`
	CreatedAt           time.Time       `json:"created_at"`
	UpdatedAt           time.Time       `json:"updated_at"`
}

// TaskCampaignStop mirrors one append-only history row in task_campaign_stops.
type TaskCampaignStop struct {
	ID         int64           `json:"id"`
	TaskID     int64           `json:"task_id"`
	StopReason string          `json:"stop_reason"`
	StoppedAt  time.Time       `json:"stopped_at"`
	ResumedAt  *time.Time      `json:"resumed_at,omitempty"`
	ResumeNote json.RawMessage `json:"resume_note,omitempty"`
	Detail     json.RawMessage `json:"detail,omitempty"`
}

// TaskCampaignTaskUsage holds per-task budget usage and remaining caps returned
// by GET /api/tasks/{id}/campaign-state.
//
// Remaining fields are nil (omitted in JSON) when the corresponding cap is 0
// (unlimited at task level; campaign pool limits still apply), and clamped at 0
// when consumed + reserved reaches or exceeds the cap.
type TaskCampaignTaskUsage struct {
	TimeElapsedSeconds     int64    `json:"time_elapsed_seconds"`
	TimeRemainingSeconds   *int64   `json:"time_remaining_seconds,omitempty"`
	TokensUsed             int64    `json:"tokens_used"`
	TokensReserved         int64    `json:"tokens_reserved"`
	TokensRemaining        *int64   `json:"tokens_remaining,omitempty"`
	CostUsed               float64  `json:"cost_used"`
	CostReserved           float64  `json:"cost_reserved"`
	CostRemaining          *float64 `json:"cost_remaining,omitempty"`
	ObservedRequestsApprox int64    `json:"observed_requests_approx"`
	ObservedRequestsNote   string   `json:"observed_requests_note"`
}

// TaskCampaignPoolUsage holds the live shared campaign pool usage and remaining
// caps returned inside GET /api/tasks/{id}/campaign-state.
type TaskCampaignPoolUsage struct {
	CampaignID           int64      `json:"campaign_id"`
	Status               string     `json:"status"`
	Budget               Budget     `json:"budget"`
	ClockStartedAt       *time.Time `json:"clock_started_at,omitempty"`
	ElapsedSeconds       int64      `json:"elapsed_seconds"`
	TimeRemainingSeconds *int64     `json:"time_remaining_seconds,omitempty"`
	TokensConsumed       int64      `json:"tokens_consumed"`
	TokensReserved       int64      `json:"tokens_reserved"`
	TokensRemaining      *int64     `json:"tokens_remaining,omitempty"`
	CostConsumed         float64    `json:"cost_consumed"`
	CostReserved         float64    `json:"cost_reserved"`
	CostRemaining        *float64   `json:"cost_remaining,omitempty"`
}

// TaskCampaignUsageSummary groups task-level and shared campaign-pool usage.
type TaskCampaignUsageSummary struct {
	Task     TaskCampaignTaskUsage `json:"task"`
	Campaign TaskCampaignPoolUsage `json:"campaign"`
}

// TaskCampaignStateView is the API response DTO for GET /api/tasks/{id}/campaign-state.
// For pentest/redteam tasks, Applicable is false and only TaskID, EngagementMode,
// optional CampaignID, empty StopReason, and empty History are populated.
type TaskCampaignStateView struct {
	Applicable          bool                      `json:"applicable"`
	TaskID              int64                     `json:"task_id"`
	EngagementMode      string                    `json:"engagement_mode"`
	ProgramID           *int64                    `json:"program_id,omitempty"`
	CampaignID          *int64                    `json:"campaign_id,omitempty"`
	PolicyID            *int64                    `json:"policy_id,omitempty"`
	PolicySnapshot      *Policy                   `json:"policy_snapshot,omitempty"`
	StartedAt           *time.Time                `json:"started_at,omitempty"`
	LastProgressAt      *time.Time                `json:"last_progress_at,omitempty"`
	EffectiveBudget     *TaskBudget               `json:"effective_budget,omitempty"`
	EffectiveStagnation *Stagnation               `json:"effective_stagnation,omitempty"`
	BudgetOverride      *TaskBudgetPatch          `json:"budget_override,omitempty"`
	StagnationOverride  *StagnationPatch          `json:"stagnation_override,omitempty"`
	Usage               *TaskCampaignUsageSummary `json:"usage,omitempty"`
	StopReason          string                    `json:"stop_reason"`
	StoppedAt           *time.Time                `json:"stopped_at,omitempty"`
	History             []TaskCampaignStop        `json:"history"`
	CreatedAt           *time.Time                `json:"created_at,omitempty"`
	UpdatedAt           *time.Time                `json:"updated_at,omitempty"`
}

// TaskEngagementPatch describes pre-start updates applied via
// PUT /api/tasks/{id}/campaign before first_run_at and terminal status.
type TaskEngagementPatch struct {
	EngagementMode     *string
	CampaignIDSet      bool
	CampaignID         *int64
	TaskBudgetOverride *TaskBudgetPatch
	StagnationOverride *StagnationPatch
}

// =====================================================================
// Pure validation, merge, and usage calculation helpers
// =====================================================================

// NormalizeEngagementMode validates a task engagement mode. Empty input
// normalizes to EngagementModePentest.
func NormalizeEngagementMode(mode string) (string, error) {
	m := strings.TrimSpace(mode)
	if m == "" {
		return EngagementModePentest, nil
	}
	switch m {
	case EngagementModePentest, EngagementModeBounty, EngagementModeRedteam:
		return m, nil
	default:
		return "", validationErr("invalid engagement_mode %q (must be pentest, bounty, or redteam)", mode)
	}
}

// RemainingInt64 computes max(0, limit - used). When limit <= 0 the dimension
// is unlimited and nil is returned (omitted in JSON responses).
func RemainingInt64(limit, used int64) *int64 {
	if limit <= 0 {
		return nil
	}
	rem := limit - used
	if rem < 0 {
		rem = 0
	}
	return &rem
}

// RemainingFloat64 computes max(0, limit - used). When limit <= 0 the dimension
// is unlimited and nil is returned (omitted in JSON responses).
func RemainingFloat64(limit, used float64) *float64 {
	if limit <= 0 {
		return nil
	}
	rem := limit - used
	if rem < 0 {
		rem = 0
	}
	return &rem
}

// ElapsedSeconds computes whole elapsed seconds between startedAt and
// min(now, stoppedAt) (falling back to min(now, completedAt) when stoppedAt is
// nil). Returns 0 when startedAt is nil or in the future relative to the end.
func ElapsedSeconds(startedAt, stoppedAt, completedAt *time.Time, now time.Time) int64 {
	if startedAt == nil {
		return 0
	}
	endRef := now
	if stoppedAt != nil {
		if stoppedAt.Before(endRef) {
			endRef = *stoppedAt
		}
	} else if completedAt != nil && completedAt.Before(endRef) {
		endRef = *completedAt
	}
	elapsed := int64(endRef.Sub(*startedAt).Seconds())
	if elapsed < 0 {
		return 0
	}
	return elapsed
}

func cloneInt64Ptr(v *int64) *int64 {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}

func cloneFloat64Ptr(v *float64) *float64 {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}

func cloneBoolPtr(v *bool) *bool {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}

func mergeTaskBudgetPatch(base TaskBudgetPatch, patch *TaskBudgetPatch) TaskBudgetPatch {
	out := TaskBudgetPatch{
		TimeSeconds: cloneInt64Ptr(base.TimeSeconds),
		MaxTokens:   cloneInt64Ptr(base.MaxTokens),
		MaxCostUSD:  cloneFloat64Ptr(base.MaxCostUSD),
	}
	if patch == nil {
		return out
	}
	if patch.TimeSeconds != nil {
		out.TimeSeconds = cloneInt64Ptr(patch.TimeSeconds)
	}
	if patch.MaxTokens != nil {
		out.MaxTokens = cloneInt64Ptr(patch.MaxTokens)
	}
	if patch.MaxCostUSD != nil {
		out.MaxCostUSD = cloneFloat64Ptr(patch.MaxCostUSD)
	}
	return out
}

func mergeStagnationPatch(base StagnationPatch, patch *StagnationPatch) StagnationPatch {
	out := StagnationPatch{
		Enabled:       cloneBoolPtr(base.Enabled),
		WindowSeconds: cloneInt64Ptr(base.WindowSeconds),
	}
	if patch == nil {
		return out
	}
	if patch.Enabled != nil {
		out.Enabled = cloneBoolPtr(patch.Enabled)
	}
	if patch.WindowSeconds != nil {
		out.WindowSeconds = cloneInt64Ptr(patch.WindowSeconds)
	}
	return out
}

// ResolveTaskCampaignSetup validates campaign/program/policy integrity and
// computes the effective task budget caps and stagnation settings for a bounty
// task by merging overrides onto the campaign defaults.
func ResolveTaskCampaignSetup(
	camp *Campaign,
	prog *Program,
	pol *Policy,
	budgetOverride *TaskBudgetPatch,
	stagnationOverride *StagnationPatch,
) (TaskBudget, Stagnation, error) {
	if err := validateCampaignChain(camp, prog, pol); err != nil {
		return TaskBudget{}, Stagnation{}, err
	}
	if budgetOverride != nil {
		if err := ValidateTaskBudgetPatch(*budgetOverride); err != nil {
			return TaskBudget{}, Stagnation{}, err
		}
	}
	if stagnationOverride != nil {
		if err := ValidateStagnationPatch(*stagnationOverride); err != nil {
			return TaskBudget{}, Stagnation{}, err
		}
	}
	effectiveBudget := MergeTaskBudget(camp.DefaultTaskBudget, budgetOverride)
	if err := ValidateTaskBudget(effectiveBudget); err != nil {
		return TaskBudget{}, Stagnation{}, err
	}
	effectiveStagnation := MergeStagnation(camp.DefaultStagnation, stagnationOverride)
	if err := ValidateStagnation(effectiveStagnation); err != nil {
		return TaskBudget{}, Stagnation{}, err
	}
	return effectiveBudget, effectiveStagnation, nil
}

func validateCampaignChain(camp *Campaign, prog *Program, pol *Policy) error {
	if camp == nil {
		return validationErr("campaign does not exist")
	}
	if camp.Status != CampaignStatusActive {
		return conflictErr("campaign %d is archived", camp.ID)
	}
	if err := ValidateCampaignBudget(camp.Budget); err != nil {
		return err
	}
	if prog == nil {
		return validationErr("program %d does not exist", camp.ProgramID)
	}
	if prog.ID != camp.ProgramID {
		return validationErr("campaign %d does not belong to program %d", camp.ID, prog.ID)
	}
	if prog.Status != ProgramStatusActive {
		return conflictErr("program %d is archived", prog.ID)
	}
	if pol == nil {
		return validationErr("policy %d does not exist", camp.PolicyID)
	}
	if pol.ID != camp.PolicyID || pol.ProgramID != camp.ProgramID {
		return validationErr("policy %d does not belong to program %d", pol.ID, camp.ProgramID)
	}
	return nil
}

// =====================================================================
// Transactional DB helpers (used by CreateTaskWithOptions & pre-start edit)
// =====================================================================

type activeCampaignBundle struct {
	Campaign *Campaign
	Program  *Program
	Policy   *Policy
}

// loadActiveCampaignBundleTx locks and validates campaign -> program -> company
// and campaign -> policy (same program) inside tx.
func loadActiveCampaignBundleTx(tx *sql.Tx, campaignID int64) (*activeCampaignBundle, error) {
	if campaignID <= 0 {
		return nil, validationErr("campaign_id must be > 0")
	}
	camp, err := scanCampaign(tx.QueryRow(`SELECT `+campaignCols+` FROM campaigns WHERE id = $1 FOR SHARE`, campaignID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, validationErr("campaign %d does not exist", campaignID)
	}
	if err != nil {
		return nil, err
	}

	prog, err := scanProgram(tx.QueryRow(`SELECT `+programCols+` FROM programs WHERE id = $1 FOR SHARE`, camp.ProgramID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, validationErr("program %d does not exist", camp.ProgramID)
	}
	if err != nil {
		return nil, err
	}

	var companyExists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM companies WHERE id = $1)`, prog.CompanyID).Scan(&companyExists); err != nil {
		return nil, err
	}
	if !companyExists {
		return nil, validationErr("company %d does not exist", prog.CompanyID)
	}

	pol, err := scanPolicy(tx.QueryRow(`SELECT `+policyCols+` FROM policies WHERE id = $1 FOR SHARE`, camp.PolicyID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, validationErr("policy %d does not exist", camp.PolicyID)
	}
	if err != nil {
		return nil, err
	}

	if err := validateCampaignChain(camp, prog, pol); err != nil {
		return nil, err
	}
	return &activeCampaignBundle{
		Campaign: camp,
		Program:  prog,
		Policy:   pol,
	}, nil
}

func upsertTaskCampaignStateTx(
	tx *sql.Tx,
	taskID int64,
	bundle *activeCampaignBundle,
	effectiveBudget TaskBudget,
	effectiveStagnation Stagnation,
	budgetOverride TaskBudgetPatch,
	stagnationOverride StagnationPatch,
) error {
	if _, err := tx.Exec(
		`INSERT INTO campaign_budget_state(campaign_id) VALUES ($1) ON CONFLICT (campaign_id) DO NOTHING`,
		bundle.Campaign.ID,
	); err != nil {
		return err
	}

	policyJSON, err := json.Marshal(bundle.Policy)
	if err != nil {
		return fmt.Errorf("marshal policy_snapshot: %w", err)
	}
	effBudgetJSON, err := json.Marshal(effectiveBudget)
	if err != nil {
		return fmt.Errorf("marshal effective_budget: %w", err)
	}
	effStagJSON, err := json.Marshal(effectiveStagnation)
	if err != nil {
		return fmt.Errorf("marshal effective_stagnation: %w", err)
	}
	budgetOvrJSON, err := json.Marshal(budgetOverride)
	if err != nil {
		return fmt.Errorf("marshal budget_override: %w", err)
	}
	stagOvrJSON, err := json.Marshal(stagnationOverride)
	if err != nil {
		return fmt.Errorf("marshal stagnation_override: %w", err)
	}

	_, err = tx.Exec(`
INSERT INTO task_campaign_state(
    task_id, program_id, campaign_id, policy_id,
    policy_snapshot, effective_budget, effective_stagnation,
    budget_override, stagnation_override
)
VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb, $7::jsonb, $8::jsonb, $9::jsonb)
ON CONFLICT (task_id) DO UPDATE SET
    program_id           = EXCLUDED.program_id,
    campaign_id          = EXCLUDED.campaign_id,
    policy_id            = EXCLUDED.policy_id,
    policy_snapshot      = EXCLUDED.policy_snapshot,
    effective_budget     = EXCLUDED.effective_budget,
    effective_stagnation = EXCLUDED.effective_stagnation,
    budget_override      = EXCLUDED.budget_override,
    stagnation_override  = EXCLUDED.stagnation_override,
    updated_at           = now()`,
		taskID, bundle.Program.ID, bundle.Campaign.ID, bundle.Policy.ID,
		string(policyJSON), string(effBudgetJSON), string(effStagJSON),
		string(budgetOvrJSON), string(stagOvrJSON),
	)
	return err
}

// =====================================================================
// Readers & Pre-Start Mutations
// =====================================================================

const taskCampaignStateCols = `
s.task_id, s.program_id, s.campaign_id, s.policy_id,
s.policy_snapshot, s.effective_budget, s.effective_stagnation,
s.budget_override, s.stagnation_override,
s.tokens_reserved, s.tokens_consumed,
s.cost_reserved::double precision, s.cost_consumed::double precision,
s.last_progress_at, s.stop_reason, s.stopped_at,
s.created_at, s.updated_at`

func scanTaskCampaignState(sc interface{ Scan(...any) error }) (*TaskCampaignState, error) {
	var (
		st             TaskCampaignState
		policyRaw      []byte
		effBudgetRaw   []byte
		effStagRaw     []byte
		budgetOvrRaw   []byte
		stagOvrRaw     []byte
		lastProgressAt sql.NullTime
		stoppedAt      sql.NullTime
	)
	if err := sc.Scan(
		&st.TaskID, &st.ProgramID, &st.CampaignID, &st.PolicyID,
		&policyRaw, &effBudgetRaw, &effStagRaw,
		&budgetOvrRaw, &stagOvrRaw,
		&st.TokensReserved, &st.TokensConsumed,
		&st.CostReserved, &st.CostConsumed,
		&lastProgressAt, &st.StopReason, &stoppedAt,
		&st.CreatedAt, &st.UpdatedAt,
	); err != nil {
		return nil, err
	}
	if len(policyRaw) > 0 {
		if err := json.Unmarshal(policyRaw, &st.PolicySnapshot); err != nil {
			return nil, fmt.Errorf("decode task_campaign_state.policy_snapshot: %w", err)
		}
	}
	if st.PolicySnapshot.Exclusions == nil {
		st.PolicySnapshot.Exclusions = []PolicyExclusion{}
	}
	if st.PolicySnapshot.RateLimits == nil {
		st.PolicySnapshot.RateLimits = []RateLimitRule{}
	}
	if st.PolicySnapshot.TestAccounts == nil {
		st.PolicySnapshot.TestAccounts = []TestAccount{}
	}
	if st.PolicySnapshot.KnownIssues == nil {
		st.PolicySnapshot.KnownIssues = []KnownIssue{}
	}
	if st.PolicySnapshot.Window.Timezone == "" {
		st.PolicySnapshot.Window.Timezone = "UTC"
	}
	if len(effBudgetRaw) > 0 {
		if err := json.Unmarshal(effBudgetRaw, &st.EffectiveBudget); err != nil {
			return nil, fmt.Errorf("decode task_campaign_state.effective_budget: %w", err)
		}
	}
	if len(effStagRaw) > 0 {
		if err := json.Unmarshal(effStagRaw, &st.EffectiveStagnation); err != nil {
			return nil, fmt.Errorf("decode task_campaign_state.effective_stagnation: %w", err)
		}
	}
	if len(budgetOvrRaw) > 0 {
		if err := json.Unmarshal(budgetOvrRaw, &st.BudgetOverride); err != nil {
			return nil, fmt.Errorf("decode task_campaign_state.budget_override: %w", err)
		}
	}
	if len(stagOvrRaw) > 0 {
		if err := json.Unmarshal(stagOvrRaw, &st.StagnationOverride); err != nil {
			return nil, fmt.Errorf("decode task_campaign_state.stagnation_override: %w", err)
		}
	}
	if lastProgressAt.Valid {
		t := lastProgressAt.Time.UTC()
		st.LastProgressAt = &t
	}
	if stoppedAt.Valid {
		t := stoppedAt.Time.UTC()
		st.StoppedAt = &t
	}
	return &st, nil
}

// GetTaskCampaignState returns the persisted task_campaign_state for an alive
// bounty task, or NotFoundError if absent/deleted.
func (d *DB) GetTaskCampaignState(taskID int64) (*TaskCampaignState, error) {
	if taskID <= 0 {
		return nil, notFoundErr("task campaign state not found")
	}
	st, err := scanTaskCampaignState(d.QueryRow(`
SELECT `+taskCampaignStateCols+`
FROM task_campaign_state s
JOIN tasks t ON t.id = s.task_id
WHERE s.task_id = $1 AND t.deleted_at IS NULL`, taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, notFoundErr("task campaign state not found")
	}
	return st, err
}

// ListTaskCampaignStatesByCampaign returns all task_campaign_state rows for
// live tasks linked to campaignID, newest task first.
func (d *DB) ListTaskCampaignStatesByCampaign(campaignID int64) ([]*TaskCampaignState, error) {
	if campaignID <= 0 {
		return nil, validationErr("campaign_id must be > 0")
	}
	rows, err := d.Query(`
SELECT `+taskCampaignStateCols+`
FROM task_campaign_state s
JOIN tasks t ON t.id = s.task_id
WHERE s.campaign_id = $1 AND t.deleted_at IS NULL
ORDER BY s.task_id DESC`, campaignID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*TaskCampaignState, 0)
	for rows.Next() {
		st, err := scanTaskCampaignState(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// ListTaskCampaignStops returns the stop/resume history for taskID (newest first).
func (d *DB) ListTaskCampaignStops(taskID int64) ([]TaskCampaignStop, error) {
	if taskID <= 0 {
		return []TaskCampaignStop{}, nil
	}
	rows, err := d.Query(`
SELECT id, task_id, stop_reason, stopped_at, resumed_at, resume_note, detail
FROM task_campaign_stops
WHERE task_id = $1
ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]TaskCampaignStop, 0)
	for rows.Next() {
		var (
			item       TaskCampaignStop
			resumedAt  sql.NullTime
			resumeNote []byte
			detail     []byte
		)
		if err := rows.Scan(&item.ID, &item.TaskID, &item.StopReason, &item.StoppedAt, &resumedAt, &resumeNote, &detail); err != nil {
			return nil, err
		}
		item.StoppedAt = item.StoppedAt.UTC()
		if resumedAt.Valid {
			t := resumedAt.Time.UTC()
			item.ResumedAt = &t
		}
		if len(resumeNote) == 0 {
			item.ResumeNote = json.RawMessage(`{}`)
		} else {
			item.ResumeNote = append(json.RawMessage(nil), resumeNote...)
		}
		if len(detail) == 0 {
			item.Detail = json.RawMessage(`{}`)
		} else {
			item.Detail = append(json.RawMessage(nil), detail...)
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// ObservedRequestsApproxForTask derives a soft, approximate count of
// egress-capable tool invocations from tool_usage for taskID.
// 1 Bash pode gerar N requisições; P1 real fará medição determinística de
// requisições HTTP no proxy. Never used as a hard budget or stop condition.
func (d *DB) ObservedRequestsApproxForTask(taskID int64) (int64, error) {
	if taskID <= 0 {
		return 0, nil
	}
	var count int64
	err := d.QueryRow(`
SELECT COUNT(*)
FROM tool_usage tu
WHERE tu.task_id = $1
  AND `+egressToolUsageFilter, taskID).Scan(&count)
	if err != nil {
		return 0, err
	}
	return count, nil
}

// GetTaskCampaignStateView builds the full campaign-state DTO for API callers.
// For pentest/redteam tasks it returns Applicable=false with mode and optional
// campaign_id. For bounty tasks it returns snapshot, effective caps, stagnation,
// task & campaign pool usage (from persisted counters + live campaign budget),
// stop status, and stop/resume history.
func (d *DB) GetTaskCampaignStateView(taskID int64) (*TaskCampaignStateView, error) {
	if taskID <= 0 {
		return nil, notFoundErr("task not found")
	}

	var (
		tid         int64
		mode        string
		campaignID  sql.NullInt64
		firstRunAt  sql.NullTime
		completedAt sql.NullTime
	)
	err := d.QueryRow(`
SELECT id, COALESCE(NULLIF(engagement_mode,''),'pentest'), campaign_id, first_run_at, completed_at
FROM tasks
WHERE id = $1 AND deleted_at IS NULL`, taskID).Scan(&tid, &mode, &campaignID, &firstRunAt, &completedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, notFoundErr("task not found")
	}
	if err != nil {
		return nil, err
	}

	var cidPtr *int64
	if campaignID.Valid {
		v := campaignID.Int64
		cidPtr = &v
	}
	if mode != EngagementModeBounty {
		return &TaskCampaignStateView{
			Applicable:     false,
			TaskID:         tid,
			EngagementMode: mode,
			CampaignID:     cidPtr,
			StopReason:     "",
			History:        []TaskCampaignStop{},
		}, nil
	}

	st, err := d.GetTaskCampaignState(taskID)
	if err != nil {
		return nil, err
	}
	camp, err := d.GetCampaign(st.CampaignID)
	if err != nil {
		return nil, err
	}

	var (
		clockStartedAt sql.NullTime
		campTokRes     int64
		campTokCons    int64
		campCostRes    float64
		campCostCons   float64
	)
	err = d.QueryRow(`
SELECT clock_started_at, tokens_reserved, tokens_consumed,
       cost_reserved::double precision, cost_consumed::double precision
FROM campaign_budget_state
WHERE campaign_id = $1`, st.CampaignID).Scan(&clockStartedAt, &campTokRes, &campTokCons, &campCostRes, &campCostCons)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	history, err := d.ListTaskCampaignStops(taskID)
	if err != nil {
		return nil, err
	}
	obsReq, err := d.ObservedRequestsApproxForTask(taskID)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	var startedAtPtr, completedAtPtr *time.Time
	if firstRunAt.Valid {
		t := firstRunAt.Time.UTC()
		startedAtPtr = &t
	}
	if completedAt.Valid {
		t := completedAt.Time.UTC()
		completedAtPtr = &t
	}
	taskElapsed := ElapsedSeconds(startedAtPtr, st.StoppedAt, completedAtPtr, now)

	var clockStartedPtr *time.Time
	if clockStartedAt.Valid {
		t := clockStartedAt.Time.UTC()
		clockStartedPtr = &t
	}
	campElapsed := ElapsedSeconds(clockStartedPtr, nil, nil, now)

	progID := st.ProgramID
	campID := st.CampaignID
	polID := st.PolicyID
	polSnap := st.PolicySnapshot
	effBudget := st.EffectiveBudget
	effStag := st.EffectiveStagnation
	budgetOvr := st.BudgetOverride
	stagOvr := st.StagnationOverride
	createdAt := st.CreatedAt.UTC()
	updatedAt := st.UpdatedAt.UTC()

	return &TaskCampaignStateView{
		Applicable:          true,
		TaskID:              tid,
		EngagementMode:      mode,
		ProgramID:           &progID,
		CampaignID:          &campID,
		PolicyID:            &polID,
		PolicySnapshot:      &polSnap,
		StartedAt:           startedAtPtr,
		LastProgressAt:      st.LastProgressAt,
		EffectiveBudget:     &effBudget,
		EffectiveStagnation: &effStag,
		BudgetOverride:      &budgetOvr,
		StagnationOverride:  &stagOvr,
		Usage: &TaskCampaignUsageSummary{
			Task: TaskCampaignTaskUsage{
				TimeElapsedSeconds:     taskElapsed,
				TimeRemainingSeconds:   RemainingInt64(effBudget.TimeSeconds, taskElapsed),
				TokensUsed:             st.TokensConsumed,
				TokensReserved:         st.TokensReserved,
				TokensRemaining:        RemainingInt64(effBudget.MaxTokens, st.TokensConsumed+st.TokensReserved),
				CostUsed:               st.CostConsumed,
				CostReserved:           st.CostReserved,
				CostRemaining:          RemainingFloat64(effBudget.MaxCostUSD, st.CostConsumed+st.CostReserved),
				ObservedRequestsApprox: obsReq,
				ObservedRequestsNote:   ObservedRequestsApproxNote,
			},
			Campaign: TaskCampaignPoolUsage{
				CampaignID:           camp.ID,
				Status:               camp.Status,
				Budget:               camp.Budget,
				ClockStartedAt:       clockStartedPtr,
				ElapsedSeconds:       campElapsed,
				TimeRemainingSeconds: RemainingInt64(camp.Budget.TimeSeconds, campElapsed),
				TokensConsumed:       campTokCons,
				TokensReserved:       campTokRes,
				TokensRemaining:      RemainingInt64(camp.Budget.MaxTokens, campTokCons+campTokRes),
				CostConsumed:         campCostCons,
				CostReserved:         campCostRes,
				CostRemaining:        RemainingFloat64(camp.Budget.MaxCostUSD, campCostCons+campCostRes),
			},
		},
		StopReason: st.StopReason,
		StoppedAt:  st.StoppedAt,
		History:    history,
		CreatedAt:  &createdAt,
		UpdatedAt:  &updatedAt,
	}, nil
}

// UpdateTaskEngagementPreStart atomically mutates engagement_mode, campaign_id,
// and bounty budget/stagnation overrides for a task that has not yet started
// (first_run_at IS NULL) and is not in a terminal status.
func (d *DB) UpdateTaskEngagementPreStart(taskID int64, patch TaskEngagementPatch) (*Task, error) {
	if taskID <= 0 {
		return nil, notFoundErr("task not found")
	}
	if patch.EngagementMode == nil && !patch.CampaignIDSet && patch.TaskBudgetOverride == nil && patch.StagnationOverride == nil {
		return nil, validationErr("at least one of engagement_mode, campaign_id, campaign_task_budget, or campaign_stagnation is required")
	}

	var requestedMode *string
	if patch.EngagementMode != nil {
		raw := strings.TrimSpace(*patch.EngagementMode)
		if raw == "" {
			return nil, validationErr("engagement_mode cannot be empty")
		}
		m, err := NormalizeEngagementMode(raw)
		if err != nil {
			return nil, err
		}
		requestedMode = &m
	}
	if patch.CampaignIDSet && patch.CampaignID != nil && *patch.CampaignID <= 0 {
		return nil, validationErr("campaign_id must be > 0")
	}
	if patch.TaskBudgetOverride != nil {
		if err := ValidateTaskBudgetPatch(*patch.TaskBudgetOverride); err != nil {
			return nil, err
		}
	}
	if patch.StagnationOverride != nil {
		if err := ValidateStagnationPatch(*patch.StagnationOverride); err != nil {
			return nil, err
		}
	}

	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	var (
		status     string
		firstRunAt sql.NullTime
		curMode    string
		curCampID  sql.NullInt64
	)
	err = tx.QueryRow(`
SELECT status, first_run_at, COALESCE(NULLIF(engagement_mode,''),'pentest'), campaign_id
FROM tasks
WHERE id = $1 AND deleted_at IS NULL
FOR UPDATE`, taskID).Scan(&status, &firstRunAt, &curMode, &curCampID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, notFoundErr("task not found")
	}
	if err != nil {
		return nil, err
	}

	if firstRunAt.Valid {
		return nil, conflictErr("cannot edit task engagement or campaign after task has started")
	}
	if IsTerminal(status) {
		return nil, conflictErr("cannot edit task engagement or campaign for terminal task (%s)", status)
	}

	newMode := curMode
	if requestedMode != nil {
		newMode = *requestedMode
	}

	var newCampID *int64
	if patch.CampaignIDSet {
		newCampID = cloneInt64Ptr(patch.CampaignID)
	} else if curCampID.Valid {
		v := curCampID.Int64
		newCampID = &v
	}

	switch newMode {
	case EngagementModeBounty:
		if newCampID == nil {
			return nil, validationErr("campaign_id is required for bounty tasks")
		}
		bundle, err := loadActiveCampaignBundleTx(tx, *newCampID)
		if err != nil {
			return nil, err
		}

		// Preserve existing overrides only when remaining on the same campaign;
		// switching campaigns or entering bounty mode starts from the target
		// campaign's defaults plus whatever overrides this request specifies.
		var baseBudgetOvr TaskBudgetPatch
		var baseStagOvr StagnationPatch
		existing, err := scanTaskCampaignState(tx.QueryRow(`
SELECT `+taskCampaignStateCols+`
FROM task_campaign_state s
WHERE s.task_id = $1
FOR UPDATE`, taskID))
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if existing != nil && existing.CampaignID == *newCampID {
			baseBudgetOvr = existing.BudgetOverride
			baseStagOvr = existing.StagnationOverride
		}

		budgetOvr := mergeTaskBudgetPatch(baseBudgetOvr, patch.TaskBudgetOverride)
		stagOvr := mergeStagnationPatch(baseStagOvr, patch.StagnationOverride)
		effBudget, effStag, err := ResolveTaskCampaignSetup(bundle.Campaign, bundle.Program, bundle.Policy, &budgetOvr, &stagOvr)
		if err != nil {
			return nil, err
		}

		if _, err := tx.Exec(`UPDATE tasks SET engagement_mode = $2, campaign_id = $3 WHERE id = $1`, taskID, newMode, *newCampID); err != nil {
			return nil, err
		}
		if err := upsertTaskCampaignStateTx(tx, taskID, bundle, effBudget, effStag, budgetOvr, stagOvr); err != nil {
			return nil, err
		}

	case EngagementModePentest, EngagementModeRedteam:
		if patch.TaskBudgetOverride != nil {
			return nil, validationErr("campaign_task_budget is only allowed for bounty tasks")
		}
		if patch.StagnationOverride != nil {
			return nil, validationErr("campaign_stagnation is only allowed for bounty tasks")
		}
		if newCampID != nil {
			if _, err := loadActiveCampaignBundleTx(tx, *newCampID); err != nil {
				return nil, err
			}
		}
		if _, err := tx.Exec(`UPDATE tasks SET engagement_mode = $2, campaign_id = $3 WHERE id = $1`, taskID, newMode, newCampID); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`DELETE FROM task_campaign_state WHERE task_id = $1`, taskID); err != nil {
			return nil, err
		}

	default:
		return nil, validationErr("invalid engagement_mode %q", newMode)
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	updated, err := d.GetTask(taskID)
	if err != nil {
		return nil, err
	}
	if updated == nil {
		return nil, notFoundErr("task not found")
	}
	return updated, nil
}
