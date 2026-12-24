package db

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/net/idna"
)

// Status values for programs and campaigns.
const (
	ProgramStatusActive   = "active"
	ProgramStatusArchived = "archived"

	CampaignStatusActive   = "active"
	CampaignStatusArchived = "archived"
)

// Validation and pagination bounds for campaign domain entities.
const (
	DefaultCampaignListLimit = 100
	MaxCampaignListLimit     = 500

	MaxCampaignListItems      = 200
	MaxCampaignShortString    = 200
	MaxCampaignURLString      = 2048
	MaxCampaignLongString     = 4000
	MaxSubmissionBodyBytes    = 64 * 1024 // 64 KiB
	MaxCampaignDurationSecs   = 100 * 365 * 24 * 3600
	budgetFloatCompareEpsilon = 1e-9

	ObservedRequestsApproxNote = "approximate count of egress-capable tool calls; not a hard limit or security control (1 Bash call may issue multiple HTTP requests)"
)

// Sentinel errors mapped by HTTP handlers (400 / 404 / 409).
var (
	ErrNotFound   = errors.New("not found")
	ErrValidation = errors.New("validation error")
	ErrConflict   = errors.New("conflict")
)

// ValidationError carries a client-facing validation message and wraps ErrValidation.
type ValidationError struct {
	Message string
}

func (e *ValidationError) Error() string { return e.Message }
func (e *ValidationError) Unwrap() error { return ErrValidation }

// NotFoundError carries a client-facing not-found message and wraps ErrNotFound.
type NotFoundError struct {
	Message string
}

func (e *NotFoundError) Error() string { return e.Message }
func (e *NotFoundError) Unwrap() error { return ErrNotFound }

// ConflictError carries a client-facing conflict message and wraps ErrConflict.
type ConflictError struct {
	Message string
}

func (e *ConflictError) Error() string { return e.Message }
func (e *ConflictError) Unwrap() error { return ErrConflict }

func validationErr(format string, args ...any) error {
	return &ValidationError{Message: fmt.Sprintf(format, args...)}
}

func notFoundErr(format string, args ...any) error {
	return &NotFoundError{Message: fmt.Sprintf(format, args...)}
}

func conflictErr(format string, args ...any) error {
	return &ConflictError{Message: fmt.Sprintf(format, args...)}
}

var (
	reDailyHHMM            = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	reSubmissionFieldName  = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	validExclusionTypes    = map[string]bool{"root_domain": true, "subdomain": true, "wildcard": true, "url": true, "ip": true, "cidr": true, "other": true}
	validRateLimitTargets  = map[string]bool{"global": true, "host": true, "path_prefix": true}
	validWindowDays        = map[string]bool{"mon": true, "tue": true, "wed": true, "thu": true, "fri": true, "sat": true, "sun": true}
	validAllowedHTTPMethod = map[string]bool{"GET": true, "HEAD": true, "OPTIONS": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true}
	validKnownDispositions = map[string]bool{"out_of_scope": true, "duplicate": true, "accepted_risk": true, "informational": true, "other": true}
)

// strictDecodeObject decodes a JSON object strictly (rejecting non-objects,
// unknown keys, and trailing tokens) and surfaces decode failures as
// ValidationError so callers can map them to HTTP 400.
func strictDecodeObject(data []byte, dst any, label string) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return validationErr("%s must be a JSON object", label)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, ErrValidation) {
			return err
		}
		return validationErr("invalid %s: %v", label, err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return validationErr("invalid %s: unexpected trailing data", label)
	}
	return nil
}

// =====================================================================
// Domain models
// =====================================================================

// Program groups policies and campaigns under an existing Company (inheriting
// positive scope/assets from company_scope and assets without duplication).
type Program struct {
	ID          int64     `json:"id"`
	CompanyID   int64     `json:"company_id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// ProgramCreateInput is the payload for creating a Program.
type ProgramCreateInput struct {
	CompanyID   int64  `json:"company_id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Status      string `json:"status"`
}

// ProgramPatch holds partial updates to a Program. CompanyID is immutable.
type ProgramPatch struct {
	Name        *string `json:"name,omitempty"`
	Description *string `json:"description,omitempty"`
	Status      *string `json:"status,omitempty"`
}

// ProgramListFilter filters and paginates ListPrograms.
type ProgramListFilter struct {
	Status    string
	CompanyID *int64
	Limit     int
	Offset    int
}

// PolicyExclusion is a single negative scope rule attached to a Policy.
type PolicyExclusion struct {
	Type   string `json:"type"`
	Value  string `json:"value"`
	Note   string `json:"note,omitempty"`
	Reason string `json:"reason,omitempty"`
}

func (e *PolicyExclusion) UnmarshalJSON(data []byte) error {
	type alias PolicyExclusion
	var a alias
	if err := strictDecodeObject(data, &a, "exclusion"); err != nil {
		return err
	}
	*e = PolicyExclusion(a)
	return nil
}

// RateLimitRule is a guidance rate-limit rule stored on a Policy (not enforced in P0).
type RateLimitRule struct {
	Target            string   `json:"target"`
	TargetValue       string   `json:"target_value,omitempty"`
	RequestsPerSecond *float64 `json:"requests_per_second,omitempty"`
	RequestsPerMinute *float64 `json:"requests_per_minute,omitempty"`
	MaxConcurrent     *int     `json:"max_concurrent,omitempty"`
	Note              string   `json:"note,omitempty"`
}

func (r *RateLimitRule) UnmarshalJSON(data []byte) error {
	type alias RateLimitRule
	var a alias
	if err := strictDecodeObject(data, &a, "rate_limit"); err != nil {
		return err
	}
	*r = RateLimitRule(a)
	return nil
}

// PolicyWindow describes an optional authorized testing time window.
type PolicyWindow struct {
	Timezone   string   `json:"timezone"`
	StartAt    string   `json:"start_at,omitempty"`
	EndAt      string   `json:"end_at,omitempty"`
	DaysOfWeek []string `json:"days_of_week,omitempty"`
	DailyStart string   `json:"daily_start,omitempty"`
	DailyEnd   string   `json:"daily_end,omitempty"`
}

func (w *PolicyWindow) UnmarshalJSON(data []byte) error {
	type alias PolicyWindow
	var a alias
	if err := strictDecodeObject(data, &a, "window"); err != nil {
		return err
	}
	*w = PolicyWindow(a)
	return nil
}

// TestAccount stores non-secret test account metadata ONLY. Unknown keys
// (password, token, cookie, secret, api_key, credential, etc.) are rejected.
type TestAccount struct {
	Label      string `json:"label"`
	Identifier string `json:"identifier"`
	Role       string `json:"role,omitempty"`
	Notes      string `json:"notes,omitempty"`
}

func (a *TestAccount) UnmarshalJSON(data []byte) error {
	type alias TestAccount
	var v alias
	if err := strictDecodeObject(data, &v, "test_account"); err != nil {
		return err
	}
	*a = TestAccount(v)
	return nil
}

// SeverityRubric holds guidance descriptions per severity band.
type SeverityRubric struct {
	Critical string `json:"critical,omitempty"`
	High     string `json:"high,omitempty"`
	Medium   string `json:"medium,omitempty"`
	Low      string `json:"low,omitempty"`
	Notes    string `json:"notes,omitempty"`
}

func (r *SeverityRubric) UnmarshalJSON(data []byte) error {
	type alias SeverityRubric
	var v alias
	if err := strictDecodeObject(data, &v, "severity_rubric"); err != nil {
		return err
	}
	*r = SeverityRubric(v)
	return nil
}

// KnownIssue documents an already-known or out-of-scope issue on a Policy.
type KnownIssue struct {
	Title       string `json:"title"`
	Description string `json:"description,omitempty"`
	Disposition string `json:"disposition"`
	Reference   string `json:"reference,omitempty"`
}

func (k *KnownIssue) UnmarshalJSON(data []byte) error {
	type alias KnownIssue
	var v alias
	if err := strictDecodeObject(data, &v, "known_issue"); err != nil {
		return err
	}
	*k = KnownIssue(v)
	return nil
}

// SubmissionTemplateField defines a structured field in a SubmissionTemplate.
type SubmissionTemplateField struct {
	Name         string `json:"name"`
	Label        string `json:"label,omitempty"`
	Required     bool   `json:"required,omitempty"`
	Instructions string `json:"instructions,omitempty"`
}

func (f *SubmissionTemplateField) UnmarshalJSON(data []byte) error {
	type alias SubmissionTemplateField
	var v alias
	if err := strictDecodeObject(data, &v, "submission_template.field"); err != nil {
		return err
	}
	*f = SubmissionTemplateField(v)
	return nil
}

// SubmissionTemplate stores a report template on a Policy (stored only in P0).
type SubmissionTemplate struct {
	TitleExample string                    `json:"title_example,omitempty"`
	BodyMarkdown string                    `json:"body_markdown,omitempty"`
	Fields       []SubmissionTemplateField `json:"fields,omitempty"`
}

func (t SubmissionTemplate) isZero() bool {
	return t.TitleExample == "" && t.BodyMarkdown == "" && len(t.Fields) == 0
}

func (t *SubmissionTemplate) UnmarshalJSON(data []byte) error {
	type alias SubmissionTemplate
	var v alias
	if err := strictDecodeObject(data, &v, "submission_template"); err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return validationErr("invalid submission_template: %v", err)
	}
	if len(raw) > 0 && strings.TrimSpace(v.BodyMarkdown) == "" {
		return validationErr("submission_template.body_markdown is required")
	}
	*t = SubmissionTemplate(v)
	return nil
}

// Policy defines exclusions and RoE metadata for a Program (no positive scope).
type Policy struct {
	ID                 int64              `json:"id"`
	ProgramID          int64              `json:"program_id"`
	Name               string             `json:"name"`
	Exclusions         []PolicyExclusion  `json:"exclusions"`
	RateLimits         []RateLimitRule    `json:"rate_limits"`
	Window             PolicyWindow       `json:"window"`
	AllowedMethods     *[]string          `json:"allowed_methods"`
	TestAccounts       []TestAccount      `json:"test_accounts"`
	SeverityRubric     SeverityRubric     `json:"severity_rubric"`
	KnownIssues        []KnownIssue       `json:"known_issues"`
	SubmissionTemplate SubmissionTemplate `json:"submission_template"`
	CreatedAt          time.Time          `json:"created_at"`
	UpdatedAt          time.Time          `json:"updated_at"`
}

// PolicyInput is the payload for creating a Policy under a Program.
type PolicyInput struct {
	Name               string             `json:"name"`
	Exclusions         []PolicyExclusion  `json:"exclusions"`
	RateLimits         []RateLimitRule    `json:"rate_limits"`
	Window             *PolicyWindow      `json:"window,omitempty"`
	AllowedMethods     *[]string          `json:"allowed_methods"`
	TestAccounts       []TestAccount      `json:"test_accounts"`
	SeverityRubric     SeverityRubric     `json:"severity_rubric"`
	KnownIssues        []KnownIssue       `json:"known_issues"`
	SubmissionTemplate SubmissionTemplate `json:"submission_template"`
}

// PolicyPatch holds partial updates to a Policy. AllowedMethodsSet distinguishes
// an omitted field from an explicit null (clearing allowed_methods back to nil).
type PolicyPatch struct {
	Name               *string
	Exclusions         *[]PolicyExclusion
	RateLimits         *[]RateLimitRule
	Window             *PolicyWindow
	AllowedMethodsSet  bool
	AllowedMethods     *[]string
	TestAccounts       *[]TestAccount
	SeverityRubric     *SeverityRubric
	KnownIssues        *[]KnownIssue
	SubmissionTemplate *SubmissionTemplate
}

// BudgetPricing defines USD per 1M token pricing used to compute campaign cost.
type BudgetPricing struct {
	InputUSDPerMillion      float64 `json:"input_usd_per_million"`
	OutputUSDPerMillion     float64 `json:"output_usd_per_million"`
	CacheReadUSDPerMillion  float64 `json:"cache_read_usd_per_million"`
	CacheWriteUSDPerMillion float64 `json:"cache_write_usd_per_million"`
}

func (p *BudgetPricing) UnmarshalJSON(data []byte) error {
	type alias BudgetPricing
	var v alias
	if err := strictDecodeObject(data, &v, "budget.pricing"); err != nil {
		return err
	}
	*p = BudgetPricing(v)
	return nil
}

// Budget is the shared hard budget pool for a Campaign. There is intentionally
// no max_requests cap in P0.
type Budget struct {
	TimeSeconds int64         `json:"time_seconds"`
	MaxTokens   int64         `json:"max_tokens"`
	MaxCostUSD  float64       `json:"max_cost_usd"`
	Pricing     BudgetPricing `json:"pricing"`
}

func (b *Budget) UnmarshalJSON(data []byte) error {
	type alias Budget
	var v alias
	if err := strictDecodeObject(data, &v, "budget"); err != nil {
		return err
	}
	*b = Budget(v)
	return nil
}

// TaskBudget defines optional per-task hard caps (0/omitted = no task cap;
// campaign pool always applies). Pricing is always inherited from the campaign.
type TaskBudget struct {
	TimeSeconds int64   `json:"time_seconds,omitempty"`
	MaxTokens   int64   `json:"max_tokens,omitempty"`
	MaxCostUSD  float64 `json:"max_cost_usd,omitempty"`
}

func (b *TaskBudget) UnmarshalJSON(data []byte) error {
	type alias TaskBudget
	var v alias
	if err := strictDecodeObject(data, &v, "task_budget"); err != nil {
		return err
	}
	*b = TaskBudget(v)
	return nil
}

// TaskBudgetPatch overrides individual TaskBudget dimensions. An explicit 0
// removes the per-task cap on that dimension (campaign pool still limits).
type TaskBudgetPatch struct {
	TimeSeconds *int64   `json:"time_seconds,omitempty"`
	MaxTokens   *int64   `json:"max_tokens,omitempty"`
	MaxCostUSD  *float64 `json:"max_cost_usd,omitempty"`
}

func (p *TaskBudgetPatch) UnmarshalJSON(data []byte) error {
	type alias TaskBudgetPatch
	var v alias
	if err := strictDecodeObject(data, &v, "task_budget_patch"); err != nil {
		return err
	}
	*p = TaskBudgetPatch(v)
	return nil
}

// Stagnation configures bounty stagnation detection.
type Stagnation struct {
	Enabled       bool  `json:"enabled"`
	WindowSeconds int64 `json:"window_seconds"`
}

func (s *Stagnation) UnmarshalJSON(data []byte) error {
	type alias Stagnation
	var v alias
	if err := strictDecodeObject(data, &v, "stagnation"); err != nil {
		return err
	}
	*s = Stagnation(v)
	return nil
}

// StagnationPatch overrides Stagnation settings partially.
type StagnationPatch struct {
	Enabled       *bool  `json:"enabled,omitempty"`
	WindowSeconds *int64 `json:"window_seconds,omitempty"`
}

func (p *StagnationPatch) UnmarshalJSON(data []byte) error {
	type alias StagnationPatch
	var v alias
	if err := strictDecodeObject(data, &v, "stagnation_patch"); err != nil {
		return err
	}
	*p = StagnationPatch(v)
	return nil
}

// Campaign binds a Program and Policy with a shared hard budget pool and task defaults.
type Campaign struct {
	ID                int64      `json:"id"`
	ProgramID         int64      `json:"program_id"`
	PolicyID          int64      `json:"policy_id"`
	Name              string     `json:"name"`
	Description       string     `json:"description"`
	Status            string     `json:"status"`
	Budget            Budget     `json:"budget"`
	DefaultTaskBudget TaskBudget `json:"default_task_budget"`
	DefaultStagnation Stagnation `json:"default_stagnation"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

// CampaignCreateInput is the payload for creating a Campaign.
type CampaignCreateInput struct {
	ProgramID         int64       `json:"program_id"`
	PolicyID          int64       `json:"policy_id"`
	Name              string      `json:"name"`
	Description       string      `json:"description"`
	Status            string      `json:"status"`
	Budget            Budget      `json:"budget"`
	DefaultTaskBudget *TaskBudget `json:"default_task_budget,omitempty"`
	DefaultStagnation *Stagnation `json:"default_stagnation,omitempty"`
}

// CampaignPatch holds partial updates to a Campaign. ProgramID is immutable.
type CampaignPatch struct {
	PolicyID          *int64      `json:"policy_id,omitempty"`
	Name              *string     `json:"name,omitempty"`
	Description       *string     `json:"description,omitempty"`
	Status            *string     `json:"status,omitempty"`
	Budget            *Budget     `json:"budget,omitempty"`
	DefaultTaskBudget *TaskBudget `json:"default_task_budget,omitempty"`
	DefaultStagnation *Stagnation `json:"default_stagnation,omitempty"`
}

// CampaignListFilter filters and paginates ListCampaigns.
type CampaignListFilter struct {
	ProgramID *int64
	Status    string
	Limit     int
	Offset    int
}

// CampaignTaskUsage reports budget/consumption state for one live task linked to a campaign.
type CampaignTaskUsage struct {
	TaskID                 int64       `json:"task_id"`
	TaskName               string      `json:"task_name"`
	Status                 string      `json:"status"`
	EngagementMode         string      `json:"engagement_mode"`
	FirstRunAt             *time.Time  `json:"first_run_at,omitempty"`
	TimeElapsedSeconds     int64       `json:"time_elapsed_seconds"`
	TimeRemainingSeconds   *int64      `json:"time_remaining_seconds,omitempty"`
	EffectiveBudget        *TaskBudget `json:"effective_budget,omitempty"`
	EffectiveStagnation    *Stagnation `json:"effective_stagnation,omitempty"`
	TokensConsumed         int64       `json:"tokens_consumed"`
	TokensReserved         int64       `json:"tokens_reserved"`
	TokensRemaining        *int64      `json:"tokens_remaining,omitempty"`
	CostConsumed           float64     `json:"cost_consumed"`
	CostReserved           float64     `json:"cost_reserved"`
	CostRemaining          *float64    `json:"cost_remaining,omitempty"`
	LastProgressAt         *time.Time  `json:"last_progress_at,omitempty"`
	StopReason             string      `json:"stop_reason"`
	StoppedAt              *time.Time  `json:"stopped_at,omitempty"`
	ObservedRequestsApprox int64       `json:"observed_requests_approx"`
}

// CampaignUsage reports aggregate pool usage and per-task usage for a Campaign.
type CampaignUsage struct {
	CampaignID             int64               `json:"campaign_id"`
	ProgramID              int64               `json:"program_id"`
	Status                 string              `json:"status"`
	Budget                 Budget              `json:"budget"`
	DefaultTaskBudget      TaskBudget          `json:"default_task_budget"`
	DefaultStagnation      Stagnation          `json:"default_stagnation"`
	ClockStartedAt         *time.Time          `json:"clock_started_at,omitempty"`
	TimeElapsedSeconds     int64               `json:"time_elapsed_seconds"`
	TimeRemainingSeconds   *int64              `json:"time_remaining_seconds,omitempty"`
	TokensConsumed         int64               `json:"tokens_consumed"`
	TokensReserved         int64               `json:"tokens_reserved"`
	TokensRemaining        *int64              `json:"tokens_remaining,omitempty"`
	CostConsumed           float64             `json:"cost_consumed"`
	CostReserved           float64             `json:"cost_reserved"`
	CostRemaining          *float64            `json:"cost_remaining,omitempty"`
	ObservedRequestsApprox int64               `json:"observed_requests_approx"`
	ObservedRequestsNote   string              `json:"observed_requests_note"`
	Tasks                  []CampaignTaskUsage `json:"tasks"`
}

// =====================================================================
// Pure validation & merge helpers
// =====================================================================

// MergeTaskBudget applies a partial override onto a base TaskBudget. An explicit
// 0 in patch clears the task-level cap for that dimension (campaign pool remains).
func MergeTaskBudget(base TaskBudget, patch *TaskBudgetPatch) TaskBudget {
	out := base
	if patch == nil {
		return out
	}
	if patch.TimeSeconds != nil {
		out.TimeSeconds = *patch.TimeSeconds
	}
	if patch.MaxTokens != nil {
		out.MaxTokens = *patch.MaxTokens
	}
	if patch.MaxCostUSD != nil {
		out.MaxCostUSD = *patch.MaxCostUSD
	}
	return out
}

// MergeStagnation applies a partial override onto a base Stagnation.
func MergeStagnation(base Stagnation, patch *StagnationPatch) Stagnation {
	out := base
	if patch == nil {
		return out
	}
	if patch.Enabled != nil {
		out.Enabled = *patch.Enabled
	}
	if patch.WindowSeconds != nil {
		out.WindowSeconds = *patch.WindowSeconds
	}
	return out
}

func validateProgramStatus(status string) (string, error) {
	s := strings.TrimSpace(status)
	if s == "" {
		return ProgramStatusActive, nil
	}
	if s != ProgramStatusActive && s != ProgramStatusArchived {
		return "", validationErr("invalid program status %q (must be active or archived)", status)
	}
	return s, nil
}

func validateCampaignStatus(status string) (string, error) {
	s := strings.TrimSpace(status)
	if s == "" {
		return CampaignStatusActive, nil
	}
	if s != CampaignStatusActive && s != CampaignStatusArchived {
		return "", validationErr("invalid campaign status %q (must be active or archived)", status)
	}
	return s, nil
}

func validateRequiredName(name, field string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", validationErr("%s is required", field)
	}
	if utf8.RuneCountInString(trimmed) > MaxCampaignShortString {
		return "", validationErr("%s exceeds %d characters", field, MaxCampaignShortString)
	}
	return trimmed, nil
}

func validateOptionalString(val, field string, maxRunes int) (string, error) {
	trimmed := strings.TrimSpace(val)
	if utf8.RuneCountInString(trimmed) > maxRunes {
		return "", validationErr("%s exceeds %d characters", field, maxRunes)
	}
	return trimmed, nil
}

func validateListPagination(limit, offset int) (int, int, error) {
	if limit < 0 || limit > MaxCampaignListLimit {
		return 0, 0, validationErr("limit must be between 1 and %d", MaxCampaignListLimit)
	}
	if limit == 0 {
		limit = DefaultCampaignListLimit
	}
	if offset < 0 {
		return 0, 0, validationErr("offset must be >= 0")
	}
	return limit, offset, nil
}

func isFiniteNonNeg(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0
}

func hasWhitespaceOrControl(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validateDomainName(raw string) error {
	if raw == "" || hasWhitespaceOrControl(raw) {
		return validationErr("invalid domain %q", raw)
	}
	if strings.ContainsAny(raw, ":/?#@*") {
		return validationErr("invalid domain %q", raw)
	}
	if strings.HasPrefix(raw, ".") || strings.HasSuffix(raw, ".") {
		return validationErr("invalid domain %q", raw)
	}
	if net.ParseIP(raw) != nil || looksLikeIPAddress(raw) {
		return validationErr("domain %q must not be an IP address", raw)
	}
	ascii, err := idna.Lookup.ToASCII(raw)
	if err != nil {
		return validationErr("invalid domain %q: %v", raw, err)
	}
	ascii = strings.ToLower(ascii)
	if len(ascii) > 253 {
		return validationErr("domain %q exceeds 253 characters", raw)
	}
	labels := strings.Split(ascii, ".")
	if len(labels) < 2 {
		return validationErr("domain %q must contain at least two labels", raw)
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return validationErr("invalid domain label in %q", raw)
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
				return validationErr("invalid domain character in %q", raw)
			}
		}
	}
	tld := labels[len(labels)-1]
	hasLetter := false
	for _, r := range tld {
		if r >= 'a' && r <= 'z' {
			hasLetter = true
			break
		}
	}
	if !hasLetter || len(tld) < 2 {
		return validationErr("invalid TLD in domain %q", raw)
	}
	return nil
}

func validateHostTarget(raw string) error {
	if raw == "" || hasWhitespaceOrControl(raw) || strings.ContainsAny(raw, "/?#@") {
		return validationErr("invalid host target %q", raw)
	}
	if strings.Contains(raw, "://") {
		return validationErr("host target %q must not include scheme", raw)
	}
	if net.ParseIP(raw) != nil {
		return nil
	}
	host := raw
	if h, portStr, err := net.SplitHostPort(raw); err == nil {
		port, perr := strconv.Atoi(portStr)
		if perr != nil || port < 1 || port > 65535 {
			return validationErr("invalid port in host target %q", raw)
		}
		host = h
	}
	if net.ParseIP(host) != nil {
		return nil
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	if err := validateDomainName(host); err != nil {
		return validationErr("invalid host target %q", raw)
	}
	return nil
}

func validateHTTPURL(raw string) error {
	if raw == "" || hasWhitespaceOrControl(raw) {
		return validationErr("invalid url %q", raw)
	}
	if utf8.RuneCountInString(raw) > MaxCampaignURLString {
		return validationErr("url exceeds %d characters", MaxCampaignURLString)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return validationErr("invalid url %q: %v", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return validationErr("url %q must use http or https scheme", raw)
	}
	hostname := u.Hostname()
	if u.Host == "" || hostname == "" {
		return validationErr("url %q must include a host", raw)
	}
	if p := u.Port(); p != "" {
		port, perr := strconv.Atoi(p)
		if perr != nil || port < 1 || port > 65535 {
			return validationErr("invalid port in url %q", raw)
		}
	}
	if net.ParseIP(hostname) == nil && !strings.EqualFold(hostname, "localhost") {
		if err := validateDomainName(hostname); err != nil {
			return validationErr("invalid host in url %q", raw)
		}
	}
	return nil
}

// ValidateCampaignBudget validates the shared hard budget pool of a campaign.
func ValidateCampaignBudget(b Budget) error {
	if b.TimeSeconds < 0 || b.TimeSeconds > MaxCampaignDurationSecs {
		return validationErr("budget.time_seconds must be between 0 and %d", MaxCampaignDurationSecs)
	}
	if b.MaxTokens < 0 {
		return validationErr("budget.max_tokens must be >= 0")
	}
	if !isFiniteNonNeg(b.MaxCostUSD) {
		return validationErr("budget.max_cost_usd must be a finite number >= 0")
	}
	if !isFiniteNonNeg(b.Pricing.InputUSDPerMillion) ||
		!isFiniteNonNeg(b.Pricing.OutputUSDPerMillion) ||
		!isFiniteNonNeg(b.Pricing.CacheReadUSDPerMillion) ||
		!isFiniteNonNeg(b.Pricing.CacheWriteUSDPerMillion) {
		return validationErr("budget.pricing rates must be finite numbers >= 0")
	}
	if b.TimeSeconds <= 0 && b.MaxTokens <= 0 && b.MaxCostUSD <= 0 {
		return validationErr("campaign budget requires at least one positive hard cap (time_seconds, max_tokens, or max_cost_usd)")
	}
	if b.MaxCostUSD > 0 {
		if b.Pricing.InputUSDPerMillion <= 0 &&
			b.Pricing.OutputUSDPerMillion <= 0 &&
			b.Pricing.CacheReadUSDPerMillion <= 0 &&
			b.Pricing.CacheWriteUSDPerMillion <= 0 {
			return validationErr("campaign budget with max_cost_usd > 0 requires at least one positive pricing rate")
		}
	}
	return nil
}

// ValidateTaskBudget validates per-task budget caps (all zero/omitted is valid).
func ValidateTaskBudget(b TaskBudget) error {
	if b.TimeSeconds < 0 || b.TimeSeconds > MaxCampaignDurationSecs {
		return validationErr("task budget time_seconds must be between 0 and %d", MaxCampaignDurationSecs)
	}
	if b.MaxTokens < 0 {
		return validationErr("task budget max_tokens must be >= 0")
	}
	if !isFiniteNonNeg(b.MaxCostUSD) {
		return validationErr("task budget max_cost_usd must be a finite number >= 0")
	}
	return nil
}

// ValidateTaskBudgetPatch validates partial per-task budget cap overrides.
func ValidateTaskBudgetPatch(p TaskBudgetPatch) error {
	if p.TimeSeconds != nil && (*p.TimeSeconds < 0 || *p.TimeSeconds > MaxCampaignDurationSecs) {
		return validationErr("task budget time_seconds must be between 0 and %d", MaxCampaignDurationSecs)
	}
	if p.MaxTokens != nil && *p.MaxTokens < 0 {
		return validationErr("task budget max_tokens must be >= 0")
	}
	if p.MaxCostUSD != nil && !isFiniteNonNeg(*p.MaxCostUSD) {
		return validationErr("task budget max_cost_usd must be a finite number >= 0")
	}
	return nil
}

// ValidateStagnation validates a Stagnation configuration.
func ValidateStagnation(s Stagnation) error {
	if s.WindowSeconds < 0 || s.WindowSeconds > MaxCampaignDurationSecs {
		return validationErr("stagnation.window_seconds must be between 0 and %d", MaxCampaignDurationSecs)
	}
	if s.Enabled && s.WindowSeconds <= 0 {
		return validationErr("stagnation.window_seconds must be > 0 when enabled")
	}
	return nil
}

// ValidateStagnationPatch validates a partial Stagnation override.
func ValidateStagnationPatch(p StagnationPatch) error {
	if p.WindowSeconds != nil && (*p.WindowSeconds < 0 || *p.WindowSeconds > MaxCampaignDurationSecs) {
		return validationErr("stagnation.window_seconds must be between 0 and %d", MaxCampaignDurationSecs)
	}
	if p.Enabled != nil && *p.Enabled && p.WindowSeconds != nil && *p.WindowSeconds <= 0 {
		return validationErr("stagnation.window_seconds must be > 0 when enabled")
	}
	return nil
}

// ValidateAndNormalizePolicy validates every field of a Policy in-place and
// normalizes nil JSONB array fields to empty slices (preserving nil vs [] for
// AllowedMethods) and empty Window.Timezone to "UTC".
func ValidateAndNormalizePolicy(p *Policy) error {
	if p == nil {
		return validationErr("policy is required")
	}
	var err error
	if p.Name, err = validateOptionalString(p.Name, "name", MaxCampaignShortString); err != nil {
		return err
	}

	// Exclusions
	if p.Exclusions == nil {
		p.Exclusions = []PolicyExclusion{}
	}
	if len(p.Exclusions) > MaxCampaignListItems {
		return validationErr("exclusions exceeds maximum of %d items", MaxCampaignListItems)
	}
	for i := range p.Exclusions {
		ex := &p.Exclusions[i]
		ex.Type = strings.TrimSpace(ex.Type)
		ex.Value = strings.TrimSpace(ex.Value)
		if !validExclusionTypes[ex.Type] {
			return validationErr("exclusions[%d].type %q is invalid", i, ex.Type)
		}
		if ex.Value == "" {
			return validationErr("exclusions[%d].value is required", i)
		}
		switch ex.Type {
		case "root_domain", "subdomain":
			if err := validateDomainName(ex.Value); err != nil {
				return validationErr("exclusions[%d].value: %v", i, err)
			}
		case "wildcard":
			if !strings.HasPrefix(ex.Value, "*.") || strings.Contains(ex.Value[2:], "*") {
				return validationErr("exclusions[%d].value %q must be a wildcard domain like *.example.com", i, ex.Value)
			}
			if err := validateDomainName(ex.Value[2:]); err != nil {
				return validationErr("exclusions[%d].value: %v", i, err)
			}
		case "url":
			if err := validateHTTPURL(ex.Value); err != nil {
				return validationErr("exclusions[%d].value: %v", i, err)
			}
		case "ip":
			if net.ParseIP(ex.Value) == nil {
				return validationErr("exclusions[%d].value %q is not a valid IP", i, ex.Value)
			}
		case "cidr":
			if _, _, err := net.ParseCIDR(ex.Value); err != nil {
				return validationErr("exclusions[%d].value %q is not a valid CIDR", i, ex.Value)
			}
		case "other":
			if utf8.RuneCountInString(ex.Value) > MaxCampaignLongString {
				return validationErr("exclusions[%d].value exceeds %d characters", i, MaxCampaignLongString)
			}
		}
		if ex.Note, err = validateOptionalString(ex.Note, fmt.Sprintf("exclusions[%d].note", i), MaxCampaignLongString); err != nil {
			return err
		}
		if ex.Reason, err = validateOptionalString(ex.Reason, fmt.Sprintf("exclusions[%d].reason", i), MaxCampaignLongString); err != nil {
			return err
		}
	}

	// Rate limits
	if p.RateLimits == nil {
		p.RateLimits = []RateLimitRule{}
	}
	if len(p.RateLimits) > MaxCampaignListItems {
		return validationErr("rate_limits exceeds maximum of %d items", MaxCampaignListItems)
	}
	for i := range p.RateLimits {
		rl := &p.RateLimits[i]
		rl.Target = strings.TrimSpace(rl.Target)
		rl.TargetValue = strings.TrimSpace(rl.TargetValue)
		if !validRateLimitTargets[rl.Target] {
			return validationErr("rate_limits[%d].target %q is invalid", i, rl.Target)
		}
		switch rl.Target {
		case "global":
			if rl.TargetValue != "" {
				return validationErr("rate_limits[%d].target_value must be empty when target is global", i)
			}
		case "host":
			if rl.TargetValue == "" {
				return validationErr("rate_limits[%d].target_value is required when target is host", i)
			}
			if err := validateHostTarget(rl.TargetValue); err != nil {
				return validationErr("rate_limits[%d].target_value: %v", i, err)
			}
		case "path_prefix":
			if rl.TargetValue == "" {
				return validationErr("rate_limits[%d].target_value is required when target is path_prefix", i)
			}
			if !strings.HasPrefix(rl.TargetValue, "/") || hasWhitespaceOrControl(rl.TargetValue) || utf8.RuneCountInString(rl.TargetValue) > MaxCampaignURLString {
				return validationErr("rate_limits[%d].target_value %q must start with / and have no whitespace", i, rl.TargetValue)
			}
		}
		positiveCount := 0
		if rl.RequestsPerSecond != nil {
			if !isFiniteNonNeg(*rl.RequestsPerSecond) {
				return validationErr("rate_limits[%d].requests_per_second must be a finite number >= 0", i)
			}
			if *rl.RequestsPerSecond > 0 {
				positiveCount++
			}
		}
		if rl.RequestsPerMinute != nil {
			if !isFiniteNonNeg(*rl.RequestsPerMinute) {
				return validationErr("rate_limits[%d].requests_per_minute must be a finite number >= 0", i)
			}
			if *rl.RequestsPerMinute > 0 {
				positiveCount++
			}
		}
		if rl.MaxConcurrent != nil {
			if *rl.MaxConcurrent <= 0 {
				return validationErr("rate_limits[%d].max_concurrent must be > 0 when set", i)
			}
			positiveCount++
		}
		if positiveCount == 0 {
			return validationErr("rate_limits[%d] requires at least one positive numeric limit", i)
		}
		if rl.Note, err = validateOptionalString(rl.Note, fmt.Sprintf("rate_limits[%d].note", i), MaxCampaignLongString); err != nil {
			return err
		}
	}

	// Window
	p.Window.Timezone = strings.TrimSpace(p.Window.Timezone)
	if p.Window.Timezone == "" {
		p.Window.Timezone = "UTC"
	}
	if p.Window.Timezone == "Local" {
		return validationErr("window.timezone must be a valid IANA timezone")
	}
	if _, err := time.LoadLocation(p.Window.Timezone); err != nil {
		return validationErr("window.timezone %q is not a valid IANA timezone", p.Window.Timezone)
	}
	p.Window.StartAt = strings.TrimSpace(p.Window.StartAt)
	p.Window.EndAt = strings.TrimSpace(p.Window.EndAt)
	var startT, endT time.Time
	var hasStart, hasEnd bool
	if p.Window.StartAt != "" {
		startT, err = time.Parse(time.RFC3339, p.Window.StartAt)
		if err != nil {
			return validationErr("window.start_at must be valid RFC3339")
		}
		hasStart = true
	}
	if p.Window.EndAt != "" {
		endT, err = time.Parse(time.RFC3339, p.Window.EndAt)
		if err != nil {
			return validationErr("window.end_at must be valid RFC3339")
		}
		hasEnd = true
	}
	if hasStart && hasEnd && !endT.After(startT) {
		return validationErr("window.end_at must be after window.start_at")
	}
	if len(p.Window.DaysOfWeek) > 0 {
		seenDays := make(map[string]bool, len(p.Window.DaysOfWeek))
		days := make([]string, len(p.Window.DaysOfWeek))
		for i, d := range p.Window.DaysOfWeek {
			d = strings.TrimSpace(d)
			if !validWindowDays[d] {
				return validationErr("window.days_of_week[%d] %q is invalid (must be mon..sun)", i, d)
			}
			if seenDays[d] {
				return validationErr("window.days_of_week contains duplicate %q", d)
			}
			seenDays[d] = true
			days[i] = d
		}
		p.Window.DaysOfWeek = days
	} else {
		p.Window.DaysOfWeek = nil
	}
	p.Window.DailyStart = strings.TrimSpace(p.Window.DailyStart)
	p.Window.DailyEnd = strings.TrimSpace(p.Window.DailyEnd)
	if (p.Window.DailyStart == "") != (p.Window.DailyEnd == "") {
		return validationErr("window.daily_start and window.daily_end must both be set together")
	}
	if p.Window.DailyStart != "" {
		if !reDailyHHMM.MatchString(p.Window.DailyStart) {
			return validationErr("window.daily_start %q must match HH:MM (24h)", p.Window.DailyStart)
		}
		if !reDailyHHMM.MatchString(p.Window.DailyEnd) {
			return validationErr("window.daily_end %q must match HH:MM (24h)", p.Window.DailyEnd)
		}
		if p.Window.DailyStart == p.Window.DailyEnd {
			return validationErr("window.daily_start and window.daily_end must differ")
		}
	}

	// Allowed methods: nil = unspecified; &[]string{} = no methods; otherwise unique uppercase subset.
	if p.AllowedMethods != nil {
		methods := *p.AllowedMethods
		if methods == nil {
			methods = []string{}
		}
		seen := make(map[string]bool, len(methods))
		normalized := make([]string, len(methods))
		for i, m := range methods {
			if !validAllowedHTTPMethod[m] {
				return validationErr("allowed_methods[%d] %q is invalid (must be uppercase GET/HEAD/OPTIONS/POST/PUT/PATCH/DELETE)", i, m)
			}
			if seen[m] {
				return validationErr("allowed_methods contains duplicate %q", m)
			}
			seen[m] = true
			normalized[i] = m
		}
		p.AllowedMethods = &normalized
	}

	// Test accounts (metadata only, no secrets)
	if p.TestAccounts == nil {
		p.TestAccounts = []TestAccount{}
	}
	if len(p.TestAccounts) > MaxCampaignListItems {
		return validationErr("test_accounts exceeds maximum of %d items", MaxCampaignListItems)
	}
	for i := range p.TestAccounts {
		ta := &p.TestAccounts[i]
		if ta.Label, err = validateRequiredName(ta.Label, fmt.Sprintf("test_accounts[%d].label", i)); err != nil {
			return err
		}
		if ta.Identifier, err = validateRequiredName(ta.Identifier, fmt.Sprintf("test_accounts[%d].identifier", i)); err != nil {
			return err
		}
		if ta.Role, err = validateOptionalString(ta.Role, fmt.Sprintf("test_accounts[%d].role", i), MaxCampaignShortString); err != nil {
			return err
		}
		if ta.Notes, err = validateOptionalString(ta.Notes, fmt.Sprintf("test_accounts[%d].notes", i), MaxCampaignLongString); err != nil {
			return err
		}
	}

	// Severity rubric
	if p.SeverityRubric.Critical, err = validateOptionalString(p.SeverityRubric.Critical, "severity_rubric.critical", MaxCampaignLongString); err != nil {
		return err
	}
	if p.SeverityRubric.High, err = validateOptionalString(p.SeverityRubric.High, "severity_rubric.high", MaxCampaignLongString); err != nil {
		return err
	}
	if p.SeverityRubric.Medium, err = validateOptionalString(p.SeverityRubric.Medium, "severity_rubric.medium", MaxCampaignLongString); err != nil {
		return err
	}
	if p.SeverityRubric.Low, err = validateOptionalString(p.SeverityRubric.Low, "severity_rubric.low", MaxCampaignLongString); err != nil {
		return err
	}
	if p.SeverityRubric.Notes, err = validateOptionalString(p.SeverityRubric.Notes, "severity_rubric.notes", MaxCampaignLongString); err != nil {
		return err
	}

	// Known issues
	if p.KnownIssues == nil {
		p.KnownIssues = []KnownIssue{}
	}
	if len(p.KnownIssues) > MaxCampaignListItems {
		return validationErr("known_issues exceeds maximum of %d items", MaxCampaignListItems)
	}
	for i := range p.KnownIssues {
		ki := &p.KnownIssues[i]
		if ki.Title, err = validateRequiredName(ki.Title, fmt.Sprintf("known_issues[%d].title", i)); err != nil {
			return err
		}
		if ki.Description, err = validateOptionalString(ki.Description, fmt.Sprintf("known_issues[%d].description", i), MaxCampaignLongString); err != nil {
			return err
		}
		ki.Disposition = strings.TrimSpace(ki.Disposition)
		if !validKnownDispositions[ki.Disposition] {
			return validationErr("known_issues[%d].disposition %q is invalid", i, ki.Disposition)
		}
		if ki.Reference, err = validateOptionalString(ki.Reference, fmt.Sprintf("known_issues[%d].reference", i), MaxCampaignURLString); err != nil {
			return err
		}
	}

	// Submission template
	st := &p.SubmissionTemplate
	if !st.isZero() {
		if strings.TrimSpace(st.BodyMarkdown) == "" {
			return validationErr("submission_template.body_markdown is required")
		}
		if len(st.BodyMarkdown) > MaxSubmissionBodyBytes {
			return validationErr("submission_template.body_markdown exceeds %d bytes", MaxSubmissionBodyBytes)
		}
		if st.TitleExample, err = validateOptionalString(st.TitleExample, "submission_template.title_example", MaxCampaignShortString); err != nil {
			return err
		}
		if len(st.Fields) > MaxCampaignListItems {
			return validationErr("submission_template.fields exceeds maximum of %d items", MaxCampaignListItems)
		}
		seenFields := make(map[string]bool, len(st.Fields))
		for i := range st.Fields {
			f := &st.Fields[i]
			f.Name = strings.TrimSpace(f.Name)
			if !reSubmissionFieldName.MatchString(f.Name) || utf8.RuneCountInString(f.Name) > MaxCampaignShortString {
				return validationErr("submission_template.fields[%d].name %q must match ^[a-z][a-z0-9_]*$", i, f.Name)
			}
			if seenFields[f.Name] {
				return validationErr("submission_template.fields contains duplicate name %q", f.Name)
			}
			seenFields[f.Name] = true
			if f.Label, err = validateOptionalString(f.Label, fmt.Sprintf("submission_template.fields[%d].label", i), MaxCampaignShortString); err != nil {
				return err
			}
			if f.Instructions, err = validateOptionalString(f.Instructions, fmt.Sprintf("submission_template.fields[%d].instructions", i), MaxCampaignLongString); err != nil {
				return err
			}
		}
	}

	return nil
}

func isPGForeignKeyViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

// =====================================================================
// Program CRUD
// =====================================================================

const programCols = `id, company_id, name, description, status, created_at, updated_at`

func scanProgram(s interface{ Scan(...any) error }) (*Program, error) {
	p := &Program{}
	if err := s.Scan(&p.ID, &p.CompanyID, &p.Name, &p.Description, &p.Status, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return nil, err
	}
	return p, nil
}

// CreateProgram validates input, ensures the referenced Company exists, and inserts a Program.
func (d *DB) CreateProgram(in ProgramCreateInput) (*Program, error) {
	if in.CompanyID <= 0 {
		return nil, validationErr("company_id must be > 0")
	}
	name, err := validateRequiredName(in.Name, "name")
	if err != nil {
		return nil, err
	}
	desc, err := validateOptionalString(in.Description, "description", MaxCampaignLongString)
	if err != nil {
		return nil, err
	}
	status, err := validateProgramStatus(in.Status)
	if err != nil {
		return nil, err
	}

	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	var exists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM companies WHERE id = $1)`, in.CompanyID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, validationErr("company %d does not exist", in.CompanyID)
	}

	p, err := scanProgram(tx.QueryRow(`
INSERT INTO programs(company_id, name, description, status)
VALUES ($1, $2, $3, $4)
RETURNING `+programCols, in.CompanyID, name, desc, status))
	if err != nil {
		if isPGForeignKeyViolation(err) {
			return nil, validationErr("company %d does not exist", in.CompanyID)
		}
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return p, nil
}

// GetProgram returns one Program or NotFoundError.
func (d *DB) GetProgram(id int64) (*Program, error) {
	if id <= 0 {
		return nil, notFoundErr("program not found")
	}
	p, err := scanProgram(d.QueryRow(`SELECT `+programCols+` FROM programs WHERE id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, notFoundErr("program not found")
	}
	return p, err
}

// ListPrograms returns filtered and paginated Programs plus total matching count.
func (d *DB) ListPrograms(filter ProgramListFilter) ([]*Program, int, error) {
	if filter.Status != "" {
		if _, err := validateProgramStatus(filter.Status); err != nil {
			return nil, 0, err
		}
	}
	if filter.CompanyID != nil && *filter.CompanyID <= 0 {
		return nil, 0, validationErr("company_id must be > 0")
	}
	limit, offset, err := validateListPagination(filter.Limit, filter.Offset)
	if err != nil {
		return nil, 0, err
	}

	where := make([]string, 0, 2)
	args := make([]any, 0, 4)
	if filter.Status != "" {
		args = append(args, strings.TrimSpace(filter.Status))
		where = append(where, fmt.Sprintf("status = $%d", len(args)))
	}
	if filter.CompanyID != nil {
		args = append(args, *filter.CompanyID)
		where = append(where, fmt.Sprintf("company_id = $%d", len(args)))
	}
	whereClause := ""
	if len(where) > 0 {
		whereClause = " WHERE " + strings.Join(where, " AND ")
	}

	var total int
	if err := d.QueryRow(`SELECT count(*) FROM programs`+whereClause, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	listArgs := append(args, limit, offset)
	rows, err := d.Query(
		`SELECT `+programCols+` FROM programs`+whereClause+
			fmt.Sprintf(" ORDER BY id DESC LIMIT $%d OFFSET $%d", len(args)+1, len(args)+2),
		listArgs...,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]*Program, 0)
	for rows.Next() {
		p, err := scanProgram(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, p)
	}
	return out, total, rows.Err()
}

// UpdateProgram applies a partial update. An archived Program is read-only
// except for status reactivation.
func (d *DB) UpdateProgram(id int64, patch ProgramPatch) (*Program, error) {
	if id <= 0 {
		return nil, notFoundErr("program not found")
	}
	var newStatus string
	if patch.Status != nil {
		var err error
		newStatus, err = validateProgramStatus(*patch.Status)
		if err != nil {
			return nil, err
		}
	}
	var newName string
	if patch.Name != nil {
		var err error
		newName, err = validateRequiredName(*patch.Name, "name")
		if err != nil {
			return nil, err
		}
	}
	var newDesc string
	if patch.Description != nil {
		var err error
		newDesc, err = validateOptionalString(*patch.Description, "description", MaxCampaignLongString)
		if err != nil {
			return nil, err
		}
	}

	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	cur, err := scanProgram(tx.QueryRow(`SELECT `+programCols+` FROM programs WHERE id = $1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, notFoundErr("program not found")
	}
	if err != nil {
		return nil, err
	}

	if cur.Status == ProgramStatusArchived && (patch.Name != nil || patch.Description != nil) {
		return nil, conflictErr("archived program is read-only; only status may be changed")
	}

	name := cur.Name
	if patch.Name != nil {
		name = newName
	}
	desc := cur.Description
	if patch.Description != nil {
		desc = newDesc
	}
	status := cur.Status
	if patch.Status != nil {
		status = newStatus
	}

	updated, err := scanProgram(tx.QueryRow(`
UPDATE programs
SET name = $2, description = $3, status = $4, updated_at = now()
WHERE id = $1
RETURNING `+programCols, id, name, desc, status))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return updated, nil
}

// DeleteProgram deletes a Program, failing with ConflictError if any policy,
// campaign, or task references it.
func (d *DB) DeleteProgram(id int64) error {
	if id <= 0 {
		return notFoundErr("program not found")
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	var exists int
	if err := tx.QueryRow(`SELECT 1 FROM programs WHERE id = $1 FOR UPDATE`, id).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return notFoundErr("program not found")
		}
		return err
	}

	var hasDeps bool
	if err := tx.QueryRow(`
SELECT EXISTS(SELECT 1 FROM policies WHERE program_id = $1)
    OR EXISTS(SELECT 1 FROM campaigns WHERE program_id = $1)
    OR EXISTS(SELECT 1 FROM task_campaign_state WHERE program_id = $1)
    OR EXISTS(SELECT 1 FROM tasks t JOIN campaigns c ON c.id = t.campaign_id WHERE c.program_id = $1 AND t.deleted_at IS NULL)`,
		id).Scan(&hasDeps); err != nil {
		return err
	}
	if hasDeps {
		return conflictErr("program cannot be deleted while policies, campaigns, or tasks reference it")
	}

	if _, err := tx.Exec(`DELETE FROM programs WHERE id = $1`, id); err != nil {
		if isPGForeignKeyViolation(err) {
			return conflictErr("program cannot be deleted while referenced by dependent records")
		}
		return err
	}
	return tx.Commit()
}

// =====================================================================
// Policy CRUD
// =====================================================================

const policyCols = `id, program_id, name, exclusions, rate_limits, "window", allowed_methods, test_accounts, severity_rubric, known_issues, submission_template, created_at, updated_at`

func scanPolicy(s interface{ Scan(...any) error }) (*Policy, error) {
	p := &Policy{}
	var (
		exclusionsRaw []byte
		rateLimitsRaw []byte
		windowRaw     []byte
		allowedRaw    []byte
		accountsRaw   []byte
		rubricRaw     []byte
		knownRaw      []byte
		submissionRaw []byte
	)
	if err := s.Scan(
		&p.ID, &p.ProgramID, &p.Name,
		&exclusionsRaw, &rateLimitsRaw, &windowRaw, &allowedRaw,
		&accountsRaw, &rubricRaw, &knownRaw, &submissionRaw,
		&p.CreatedAt, &p.UpdatedAt,
	); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(exclusionsRaw, &p.Exclusions); err != nil {
		return nil, fmt.Errorf("decode policy.exclusions: %w", err)
	}
	if p.Exclusions == nil {
		p.Exclusions = []PolicyExclusion{}
	}
	if err := json.Unmarshal(rateLimitsRaw, &p.RateLimits); err != nil {
		return nil, fmt.Errorf("decode policy.rate_limits: %w", err)
	}
	if p.RateLimits == nil {
		p.RateLimits = []RateLimitRule{}
	}
	if err := json.Unmarshal(windowRaw, &p.Window); err != nil {
		return nil, fmt.Errorf("decode policy.window: %w", err)
	}
	if p.Window.Timezone == "" {
		p.Window.Timezone = "UTC"
	}
	if len(allowedRaw) > 0 && !bytes.Equal(bytes.TrimSpace(allowedRaw), []byte("null")) {
		var methods []string
		if err := json.Unmarshal(allowedRaw, &methods); err != nil {
			return nil, fmt.Errorf("decode policy.allowed_methods: %w", err)
		}
		if methods == nil {
			methods = []string{}
		}
		p.AllowedMethods = &methods
	}
	if err := json.Unmarshal(accountsRaw, &p.TestAccounts); err != nil {
		return nil, fmt.Errorf("decode policy.test_accounts: %w", err)
	}
	if p.TestAccounts == nil {
		p.TestAccounts = []TestAccount{}
	}
	if err := json.Unmarshal(rubricRaw, &p.SeverityRubric); err != nil {
		return nil, fmt.Errorf("decode policy.severity_rubric: %w", err)
	}
	if err := json.Unmarshal(knownRaw, &p.KnownIssues); err != nil {
		return nil, fmt.Errorf("decode policy.known_issues: %w", err)
	}
	if p.KnownIssues == nil {
		p.KnownIssues = []KnownIssue{}
	}
	if err := json.Unmarshal(submissionRaw, &p.SubmissionTemplate); err != nil {
		return nil, fmt.Errorf("decode policy.submission_template: %w", err)
	}
	return p, nil
}

func marshalPolicyColumns(p *Policy) (
	exclusions, rateLimits, windowJSON []byte,
	allowedMethods any,
	accounts, rubric, known, submission []byte,
	err error,
) {
	if exclusions, err = json.Marshal(p.Exclusions); err != nil {
		return
	}
	if rateLimits, err = json.Marshal(p.RateLimits); err != nil {
		return
	}
	if windowJSON, err = json.Marshal(p.Window); err != nil {
		return
	}
	if p.AllowedMethods != nil {
		var b []byte
		if b, err = json.Marshal(*p.AllowedMethods); err != nil {
			return
		}
		allowedMethods = string(b)
	}
	if accounts, err = json.Marshal(p.TestAccounts); err != nil {
		return
	}
	if rubric, err = json.Marshal(p.SeverityRubric); err != nil {
		return
	}
	if known, err = json.Marshal(p.KnownIssues); err != nil {
		return
	}
	if submission, err = json.Marshal(p.SubmissionTemplate); err != nil {
		return
	}
	return
}

// CreatePolicy creates a Policy under an active Program.
func (d *DB) CreatePolicy(programID int64, in PolicyInput) (*Policy, error) {
	if programID <= 0 {
		return nil, notFoundErr("program not found")
	}
	pol := &Policy{
		ProgramID:          programID,
		Name:               in.Name,
		Exclusions:         in.Exclusions,
		RateLimits:         in.RateLimits,
		AllowedMethods:     in.AllowedMethods,
		TestAccounts:       in.TestAccounts,
		SeverityRubric:     in.SeverityRubric,
		KnownIssues:        in.KnownIssues,
		SubmissionTemplate: in.SubmissionTemplate,
	}
	if in.Window != nil {
		pol.Window = *in.Window
	}
	if err := ValidateAndNormalizePolicy(pol); err != nil {
		return nil, err
	}

	exclusions, rateLimits, windowJSON, allowedMethods, accounts, rubric, known, submission, err := marshalPolicyColumns(pol)
	if err != nil {
		return nil, err
	}

	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	var progStatus string
	if err := tx.QueryRow(`SELECT status FROM programs WHERE id = $1 FOR SHARE`, programID).Scan(&progStatus); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, notFoundErr("program not found")
		}
		return nil, err
	}
	if progStatus != ProgramStatusActive {
		return nil, conflictErr("cannot create policy under archived program")
	}

	created, err := scanPolicy(tx.QueryRow(`
INSERT INTO policies(
    program_id, name, exclusions, rate_limits, "window", allowed_methods,
    test_accounts, severity_rubric, known_issues, submission_template
)
VALUES ($1, $2, $3::jsonb, $4::jsonb, $5::jsonb, $6::jsonb, $7::jsonb, $8::jsonb, $9::jsonb, $10::jsonb)
RETURNING `+policyCols,
		programID, pol.Name,
		string(exclusions), string(rateLimits), string(windowJSON), allowedMethods,
		string(accounts), string(rubric), string(known), string(submission),
	))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return created, nil
}

// GetPolicy returns one Policy or NotFoundError.
func (d *DB) GetPolicy(id int64) (*Policy, error) {
	if id <= 0 {
		return nil, notFoundErr("policy not found")
	}
	p, err := scanPolicy(d.QueryRow(`SELECT `+policyCols+` FROM policies WHERE id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, notFoundErr("policy not found")
	}
	return p, err
}

// ListPoliciesByProgram returns policies belonging to programID plus total count.
func (d *DB) ListPoliciesByProgram(programID int64, limit, offset int) ([]*Policy, int, error) {
	if programID <= 0 {
		return nil, 0, notFoundErr("program not found")
	}
	limit, offset, err := validateListPagination(limit, offset)
	if err != nil {
		return nil, 0, err
	}
	var progExists bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM programs WHERE id = $1)`, programID).Scan(&progExists); err != nil {
		return nil, 0, err
	}
	if !progExists {
		return nil, 0, notFoundErr("program not found")
	}

	var total int
	if err := d.QueryRow(`SELECT count(*) FROM policies WHERE program_id = $1`, programID).Scan(&total); err != nil {
		return nil, 0, err
	}

	rows, err := d.Query(
		`SELECT `+policyCols+` FROM policies WHERE program_id = $1 ORDER BY id DESC LIMIT $2 OFFSET $3`,
		programID, limit, offset,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]*Policy, 0)
	for rows.Next() {
		p, err := scanPolicy(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, p)
	}
	return out, total, rows.Err()
}

// UpdatePolicy patches a Policy. Policies under an archived Program cannot be updated (409).
func (d *DB) UpdatePolicy(id int64, patch PolicyPatch) (*Policy, error) {
	if id <= 0 {
		return nil, notFoundErr("policy not found")
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	cur, err := scanPolicy(tx.QueryRow(`SELECT `+policyCols+` FROM policies WHERE id = $1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, notFoundErr("policy not found")
	}
	if err != nil {
		return nil, err
	}

	var progStatus string
	if err := tx.QueryRow(`SELECT status FROM programs WHERE id = $1 FOR SHARE`, cur.ProgramID).Scan(&progStatus); err != nil {
		return nil, err
	}
	if progStatus != ProgramStatusActive {
		return nil, conflictErr("cannot modify policy under archived program")
	}

	if patch.Name != nil {
		cur.Name = *patch.Name
	}
	if patch.Exclusions != nil {
		cur.Exclusions = *patch.Exclusions
	}
	if patch.RateLimits != nil {
		cur.RateLimits = *patch.RateLimits
	}
	if patch.Window != nil {
		cur.Window = *patch.Window
	}
	if patch.AllowedMethodsSet {
		cur.AllowedMethods = patch.AllowedMethods
	}
	if patch.TestAccounts != nil {
		cur.TestAccounts = *patch.TestAccounts
	}
	if patch.SeverityRubric != nil {
		cur.SeverityRubric = *patch.SeverityRubric
	}
	if patch.KnownIssues != nil {
		cur.KnownIssues = *patch.KnownIssues
	}
	if patch.SubmissionTemplate != nil {
		cur.SubmissionTemplate = *patch.SubmissionTemplate
	}

	if err := ValidateAndNormalizePolicy(cur); err != nil {
		return nil, err
	}

	exclusions, rateLimits, windowJSON, allowedMethods, accounts, rubric, known, submission, err := marshalPolicyColumns(cur)
	if err != nil {
		return nil, err
	}

	updated, err := scanPolicy(tx.QueryRow(`
UPDATE policies
SET name = $2,
    exclusions = $3::jsonb,
    rate_limits = $4::jsonb,
    "window" = $5::jsonb,
    allowed_methods = $6::jsonb,
    test_accounts = $7::jsonb,
    severity_rubric = $8::jsonb,
    known_issues = $9::jsonb,
    submission_template = $10::jsonb,
    updated_at = now()
WHERE id = $1
RETURNING `+policyCols,
		id, cur.Name,
		string(exclusions), string(rateLimits), string(windowJSON), allowedMethods,
		string(accounts), string(rubric), string(known), string(submission),
	))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return updated, nil
}

// DeletePolicy deletes a Policy. Returns ConflictError if the parent Program is
// archived or if any Campaign or task_campaign_state references the Policy.
func (d *DB) DeletePolicy(id int64) error {
	if id <= 0 {
		return notFoundErr("policy not found")
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	var programID int64
	if err := tx.QueryRow(`SELECT program_id FROM policies WHERE id = $1 FOR UPDATE`, id).Scan(&programID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return notFoundErr("policy not found")
		}
		return err
	}

	var progStatus string
	if err := tx.QueryRow(`SELECT status FROM programs WHERE id = $1 FOR SHARE`, programID).Scan(&progStatus); err != nil {
		return err
	}
	if progStatus != ProgramStatusActive {
		return conflictErr("cannot delete policy under archived program")
	}

	var referenced bool
	if err := tx.QueryRow(`
SELECT EXISTS(SELECT 1 FROM campaigns WHERE policy_id = $1)
    OR EXISTS(SELECT 1 FROM task_campaign_state WHERE policy_id = $1)`, id).Scan(&referenced); err != nil {
		return err
	}
	if referenced {
		return conflictErr("policy cannot be deleted while referenced by a campaign or task")
	}

	if _, err := tx.Exec(`DELETE FROM policies WHERE id = $1`, id); err != nil {
		if isPGForeignKeyViolation(err) {
			return conflictErr("policy cannot be deleted while referenced by dependent records")
		}
		return err
	}
	return tx.Commit()
}

// =====================================================================
// Campaign CRUD & Usage
// =====================================================================

const campaignCols = `id, program_id, policy_id, name, description, status, budget, default_task_budget, default_stagnation, created_at, updated_at`

func scanCampaign(s interface{ Scan(...any) error }) (*Campaign, error) {
	c := &Campaign{}
	var budgetRaw, taskBudgetRaw, stagnationRaw []byte
	if err := s.Scan(
		&c.ID, &c.ProgramID, &c.PolicyID, &c.Name, &c.Description, &c.Status,
		&budgetRaw, &taskBudgetRaw, &stagnationRaw,
		&c.CreatedAt, &c.UpdatedAt,
	); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(budgetRaw, &c.Budget); err != nil {
		return nil, fmt.Errorf("decode campaign.budget: %w", err)
	}
	if err := json.Unmarshal(taskBudgetRaw, &c.DefaultTaskBudget); err != nil {
		return nil, fmt.Errorf("decode campaign.default_task_budget: %w", err)
	}
	if err := json.Unmarshal(stagnationRaw, &c.DefaultStagnation); err != nil {
		return nil, fmt.Errorf("decode campaign.default_stagnation: %w", err)
	}
	return c, nil
}

// CreateCampaign creates a Campaign and initializes its campaign_budget_state
// row in the same transaction.
func (d *DB) CreateCampaign(in CampaignCreateInput) (*Campaign, error) {
	if in.ProgramID <= 0 {
		return nil, validationErr("program_id must be > 0")
	}
	if in.PolicyID <= 0 {
		return nil, validationErr("policy_id must be > 0")
	}
	name, err := validateRequiredName(in.Name, "name")
	if err != nil {
		return nil, err
	}
	desc, err := validateOptionalString(in.Description, "description", MaxCampaignLongString)
	if err != nil {
		return nil, err
	}
	status, err := validateCampaignStatus(in.Status)
	if err != nil {
		return nil, err
	}
	if err := ValidateCampaignBudget(in.Budget); err != nil {
		return nil, err
	}

	taskBudget := TaskBudget{}
	if in.DefaultTaskBudget != nil {
		taskBudget = *in.DefaultTaskBudget
	}
	if err := ValidateTaskBudget(taskBudget); err != nil {
		return nil, err
	}

	stagnation := Stagnation{Enabled: false, WindowSeconds: 0}
	if in.DefaultStagnation != nil {
		stagnation = *in.DefaultStagnation
	}
	if err := ValidateStagnation(stagnation); err != nil {
		return nil, err
	}

	budgetJSON, err := json.Marshal(in.Budget)
	if err != nil {
		return nil, err
	}
	taskBudgetJSON, err := json.Marshal(taskBudget)
	if err != nil {
		return nil, err
	}
	stagnationJSON, err := json.Marshal(stagnation)
	if err != nil {
		return nil, err
	}

	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	var progStatus string
	if err := tx.QueryRow(`SELECT status FROM programs WHERE id = $1 FOR SHARE`, in.ProgramID).Scan(&progStatus); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, validationErr("program %d does not exist", in.ProgramID)
		}
		return nil, err
	}
	if progStatus != ProgramStatusActive {
		return nil, conflictErr("cannot create campaign under archived program")
	}

	var policyProgID int64
	if err := tx.QueryRow(`SELECT program_id FROM policies WHERE id = $1 FOR SHARE`, in.PolicyID).Scan(&policyProgID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, validationErr("policy %d does not exist", in.PolicyID)
		}
		return nil, err
	}
	if policyProgID != in.ProgramID {
		return nil, validationErr("policy %d does not belong to program %d", in.PolicyID, in.ProgramID)
	}

	created, err := scanCampaign(tx.QueryRow(`
INSERT INTO campaigns(
    program_id, policy_id, name, description, status,
    budget, default_task_budget, default_stagnation
)
VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8::jsonb)
RETURNING `+campaignCols,
		in.ProgramID, in.PolicyID, name, desc, status,
		string(budgetJSON), string(taskBudgetJSON), string(stagnationJSON),
	))
	if err != nil {
		return nil, err
	}

	if _, err := tx.Exec(`INSERT INTO campaign_budget_state(campaign_id) VALUES ($1)`, created.ID); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return created, nil
}

// GetCampaign returns one Campaign or NotFoundError.
func (d *DB) GetCampaign(id int64) (*Campaign, error) {
	if id <= 0 {
		return nil, notFoundErr("campaign not found")
	}
	c, err := scanCampaign(d.QueryRow(`SELECT `+campaignCols+` FROM campaigns WHERE id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, notFoundErr("campaign not found")
	}
	return c, err
}

// ListCampaigns returns filtered and paginated Campaigns plus total matching count.
func (d *DB) ListCampaigns(filter CampaignListFilter) ([]*Campaign, int, error) {
	if filter.ProgramID != nil && *filter.ProgramID <= 0 {
		return nil, 0, validationErr("program_id must be > 0")
	}
	if filter.Status != "" {
		if _, err := validateCampaignStatus(filter.Status); err != nil {
			return nil, 0, err
		}
	}
	limit, offset, err := validateListPagination(filter.Limit, filter.Offset)
	if err != nil {
		return nil, 0, err
	}

	where := make([]string, 0, 2)
	args := make([]any, 0, 4)
	if filter.ProgramID != nil {
		args = append(args, *filter.ProgramID)
		where = append(where, fmt.Sprintf("program_id = $%d", len(args)))
	}
	if filter.Status != "" {
		args = append(args, strings.TrimSpace(filter.Status))
		where = append(where, fmt.Sprintf("status = $%d", len(args)))
	}
	whereClause := ""
	if len(where) > 0 {
		whereClause = " WHERE " + strings.Join(where, " AND ")
	}

	var total int
	if err := d.QueryRow(`SELECT count(*) FROM campaigns`+whereClause, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	listArgs := append(args, limit, offset)
	rows, err := d.Query(
		`SELECT `+campaignCols+` FROM campaigns`+whereClause+
			fmt.Sprintf(" ORDER BY id DESC LIMIT $%d OFFSET $%d", len(args)+1, len(args)+2),
		listArgs...,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]*Campaign, 0)
	for rows.Next() {
		c, err := scanCampaign(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, c)
	}
	return out, total, rows.Err()
}

// UpdateCampaign applies a partial update to a Campaign. ProgramID cannot be
// changed. Archived campaigns are read-only except for status. Budget cannot be
// reduced below consumed + reserved usage.
func (d *DB) UpdateCampaign(id int64, patch CampaignPatch) (*Campaign, error) {
	if id <= 0 {
		return nil, notFoundErr("campaign not found")
	}

	var newStatus string
	if patch.Status != nil {
		var err error
		newStatus, err = validateCampaignStatus(*patch.Status)
		if err != nil {
			return nil, err
		}
	}
	var newName string
	if patch.Name != nil {
		var err error
		newName, err = validateRequiredName(*patch.Name, "name")
		if err != nil {
			return nil, err
		}
	}
	var newDesc string
	if patch.Description != nil {
		var err error
		newDesc, err = validateOptionalString(*patch.Description, "description", MaxCampaignLongString)
		if err != nil {
			return nil, err
		}
	}
	if patch.PolicyID != nil && *patch.PolicyID <= 0 {
		return nil, validationErr("policy_id must be > 0")
	}
	if patch.Budget != nil {
		if err := ValidateCampaignBudget(*patch.Budget); err != nil {
			return nil, err
		}
	}
	if patch.DefaultTaskBudget != nil {
		if err := ValidateTaskBudget(*patch.DefaultTaskBudget); err != nil {
			return nil, err
		}
	}
	if patch.DefaultStagnation != nil {
		if err := ValidateStagnation(*patch.DefaultStagnation); err != nil {
			return nil, err
		}
	}

	hasContent := patch.PolicyID != nil || patch.Name != nil || patch.Description != nil ||
		patch.Budget != nil || patch.DefaultTaskBudget != nil || patch.DefaultStagnation != nil

	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	cur, err := scanCampaign(tx.QueryRow(`SELECT `+campaignCols+` FROM campaigns WHERE id = $1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, notFoundErr("campaign not found")
	}
	if err != nil {
		return nil, err
	}

	if cur.Status == CampaignStatusArchived && hasContent {
		return nil, conflictErr("archived campaign is read-only; only status may be changed")
	}

	var progStatus string
	if err := tx.QueryRow(`SELECT status FROM programs WHERE id = $1 FOR SHARE`, cur.ProgramID).Scan(&progStatus); err != nil {
		return nil, err
	}
	if progStatus != ProgramStatusActive {
		if hasContent {
			return nil, conflictErr("cannot edit campaign under archived program")
		}
		if patch.Status != nil && newStatus == CampaignStatusActive {
			return nil, conflictErr("cannot activate campaign under archived program")
		}
	}

	if patch.PolicyID != nil {
		var policyProgID int64
		if err := tx.QueryRow(`SELECT program_id FROM policies WHERE id = $1 FOR SHARE`, *patch.PolicyID).Scan(&policyProgID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, validationErr("policy %d does not exist", *patch.PolicyID)
			}
			return nil, err
		}
		if policyProgID != cur.ProgramID {
			return nil, validationErr("policy %d does not belong to program %d", *patch.PolicyID, cur.ProgramID)
		}
		cur.PolicyID = *patch.PolicyID
	}

	if patch.Budget != nil {
		var (
			clockStartedAt sql.NullTime
			tokensReserved int64
			tokensConsumed int64
			costReserved   float64
			costConsumed   float64
		)
		err := tx.QueryRow(`
SELECT clock_started_at, tokens_reserved, tokens_consumed,
       cost_reserved::double precision, cost_consumed::double precision
FROM campaign_budget_state
WHERE campaign_id = $1
FOR UPDATE`, id).Scan(&clockStartedAt, &tokensReserved, &tokensConsumed, &costReserved, &costConsumed)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}

		totalTokens := tokensConsumed + tokensReserved
		totalCost := costConsumed + costReserved
		if patch.Budget.MaxTokens > 0 && patch.Budget.MaxTokens < totalTokens {
			return nil, conflictErr("cannot reduce budget.max_tokens (%d) below consumed + reserved tokens (%d)", patch.Budget.MaxTokens, totalTokens)
		}
		if patch.Budget.MaxCostUSD > 0 && patch.Budget.MaxCostUSD+budgetFloatCompareEpsilon < totalCost {
			return nil, conflictErr("cannot reduce budget.max_cost_usd (%.8f) below consumed + reserved cost (%.8f)", patch.Budget.MaxCostUSD, totalCost)
		}
		if patch.Budget.TimeSeconds > 0 && clockStartedAt.Valid {
			elapsed := time.Since(clockStartedAt.Time)
			newLimit := time.Duration(patch.Budget.TimeSeconds) * time.Second
			isReduction := cur.Budget.TimeSeconds == 0 || patch.Budget.TimeSeconds < cur.Budget.TimeSeconds
			if isReduction && elapsed > newLimit {
				return nil, conflictErr("cannot reduce budget.time_seconds (%d) below elapsed campaign time (%ds)", patch.Budget.TimeSeconds, int64(elapsed.Seconds()))
			}
		}
		cur.Budget = *patch.Budget
	}

	if patch.Name != nil {
		cur.Name = newName
	}
	if patch.Description != nil {
		cur.Description = newDesc
	}
	if patch.Status != nil {
		cur.Status = newStatus
	}
	if patch.DefaultTaskBudget != nil {
		cur.DefaultTaskBudget = *patch.DefaultTaskBudget
	}
	if patch.DefaultStagnation != nil {
		cur.DefaultStagnation = *patch.DefaultStagnation
	}

	budgetJSON, err := json.Marshal(cur.Budget)
	if err != nil {
		return nil, err
	}
	taskBudgetJSON, err := json.Marshal(cur.DefaultTaskBudget)
	if err != nil {
		return nil, err
	}
	stagnationJSON, err := json.Marshal(cur.DefaultStagnation)
	if err != nil {
		return nil, err
	}

	updated, err := scanCampaign(tx.QueryRow(`
UPDATE campaigns
SET policy_id = $2,
    name = $3,
    description = $4,
    status = $5,
    budget = $6::jsonb,
    default_task_budget = $7::jsonb,
    default_stagnation = $8::jsonb,
    updated_at = now()
WHERE id = $1
RETURNING `+campaignCols,
		id, cur.PolicyID, cur.Name, cur.Description, cur.Status,
		string(budgetJSON), string(taskBudgetJSON), string(stagnationJSON),
	))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return updated, nil
}

// DeleteCampaign deletes a Campaign. Returns ConflictError if any live task
// (deleted_at IS NULL) is linked to it. Soft-deleted task stubs are detached so
// archived/deleted tasks do not block campaign deletion.
func (d *DB) DeleteCampaign(id int64) error {
	if id <= 0 {
		return notFoundErr("campaign not found")
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	var exists int
	if err := tx.QueryRow(`SELECT 1 FROM campaigns WHERE id = $1 FOR UPDATE`, id).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return notFoundErr("campaign not found")
		}
		return err
	}

	var hasLiveTasks bool
	if err := tx.QueryRow(`
SELECT EXISTS(SELECT 1 FROM tasks WHERE campaign_id = $1 AND deleted_at IS NULL)`, id).Scan(&hasLiveTasks); err != nil {
		return err
	}
	if hasLiveTasks {
		return conflictErr("campaign cannot be deleted while live tasks reference it")
	}

	// Detach any soft-deleted task stubs before deleting the campaign.
	if _, err := tx.Exec(`
DELETE FROM task_campaign_state
WHERE campaign_id = $1
  AND task_id IN (SELECT id FROM tasks WHERE campaign_id = $1 AND deleted_at IS NOT NULL)`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE tasks SET campaign_id = NULL WHERE campaign_id = $1 AND deleted_at IS NOT NULL`, id); err != nil {
		return err
	}

	if _, err := tx.Exec(`DELETE FROM campaigns WHERE id = $1`, id); err != nil {
		if isPGForeignKeyViolation(err) {
			return conflictErr("campaign cannot be deleted while referenced by tasks")
		}
		return err
	}
	return tx.Commit()
}

// GetCampaignUsage returns aggregate campaign budget/consumption/remaining
// metrics and per-task usage for all live tasks linked to the campaign.
func (d *DB) GetCampaignUsage(id int64) (*CampaignUsage, error) {
	c, err := d.GetCampaign(id)
	if err != nil {
		return nil, err
	}

	usage := &CampaignUsage{
		CampaignID:           c.ID,
		ProgramID:            c.ProgramID,
		Status:               c.Status,
		Budget:               c.Budget,
		DefaultTaskBudget:    c.DefaultTaskBudget,
		DefaultStagnation:    c.DefaultStagnation,
		ObservedRequestsNote: ObservedRequestsApproxNote,
		Tasks:                make([]CampaignTaskUsage, 0),
	}

	var (
		clockStartedAt sql.NullTime
		tokensReserved int64
		tokensConsumed int64
		costReserved   float64
		costConsumed   float64
	)
	err = d.QueryRow(`
SELECT clock_started_at, tokens_reserved, tokens_consumed,
       cost_reserved::double precision, cost_consumed::double precision
FROM campaign_budget_state
WHERE campaign_id = $1`, id).Scan(&clockStartedAt, &tokensReserved, &tokensConsumed, &costReserved, &costConsumed)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	now := time.Now().UTC()
	usage.TokensConsumed = tokensConsumed
	usage.TokensReserved = tokensReserved
	usage.CostConsumed = costConsumed
	usage.CostReserved = costReserved
	if clockStartedAt.Valid {
		t := clockStartedAt.Time.UTC()
		usage.ClockStartedAt = &t
		elapsed := int64(now.Sub(t).Seconds())
		if elapsed < 0 {
			elapsed = 0
		}
		usage.TimeElapsedSeconds = elapsed
	}
	if c.Budget.TimeSeconds > 0 {
		rem := c.Budget.TimeSeconds - usage.TimeElapsedSeconds
		if rem < 0 {
			rem = 0
		}
		usage.TimeRemainingSeconds = &rem
	}
	if c.Budget.MaxTokens > 0 {
		rem := c.Budget.MaxTokens - (usage.TokensConsumed + usage.TokensReserved)
		if rem < 0 {
			rem = 0
		}
		usage.TokensRemaining = &rem
	}
	if c.Budget.MaxCostUSD > 0 {
		rem := c.Budget.MaxCostUSD - (usage.CostConsumed + usage.CostReserved)
		if rem < 0 {
			rem = 0
		}
		usage.CostRemaining = &rem
	}

	// Best-effort soft request approximation derived from egress-capable tool invocations.
	reqApproxByTask := map[int64]int64{}
	toolRows, err := d.Query(`
SELECT tu.task_id, COUNT(*)
FROM tool_usage tu
JOIN tasks t ON t.id = tu.task_id
WHERE t.campaign_id = $1 AND t.deleted_at IS NULL
  AND (LOWER(tu.tool_key) IN ('bash', 'webfetch', 'web_fetch', 'web_search', 'websearch', 'http_request')
       OR LOWER(tu.tool_key) LIKE 'mcp%')
GROUP BY tu.task_id`, id)
	if err != nil {
		return nil, err
	}
	for toolRows.Next() {
		var tid, cnt int64
		if err := toolRows.Scan(&tid, &cnt); err != nil {
			toolRows.Close()
			return nil, err
		}
		reqApproxByTask[tid] = cnt
		usage.ObservedRequestsApprox += cnt
	}
	if err := toolRows.Err(); err != nil {
		toolRows.Close()
		return nil, err
	}
	toolRows.Close()

	rows, err := d.Query(`
SELECT t.id, COALESCE(t.name, ''), t.status, COALESCE(t.engagement_mode, 'pentest'),
       t.first_run_at, t.completed_at,
       s.effective_budget, s.effective_stagnation,
       COALESCE(s.tokens_consumed, 0), COALESCE(s.tokens_reserved, 0),
       COALESCE(s.cost_consumed, 0)::double precision, COALESCE(s.cost_reserved, 0)::double precision,
       s.last_progress_at, COALESCE(s.stop_reason, ''), s.stopped_at
FROM tasks t
LEFT JOIN task_campaign_state s ON s.task_id = t.id
WHERE t.campaign_id = $1 AND t.deleted_at IS NULL
ORDER BY t.id DESC`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var (
			tu               CampaignTaskUsage
			firstRunAt       sql.NullTime
			completedAt      sql.NullTime
			effBudgetRaw     []byte
			effStagnationRaw []byte
			lastProgressAt   sql.NullTime
			stoppedAt        sql.NullTime
		)
		if err := rows.Scan(
			&tu.TaskID, &tu.TaskName, &tu.Status, &tu.EngagementMode,
			&firstRunAt, &completedAt,
			&effBudgetRaw, &effStagnationRaw,
			&tu.TokensConsumed, &tu.TokensReserved,
			&tu.CostConsumed, &tu.CostReserved,
			&lastProgressAt, &tu.StopReason, &stoppedAt,
		); err != nil {
			return nil, err
		}
		if firstRunAt.Valid {
			ft := firstRunAt.Time.UTC()
			tu.FirstRunAt = &ft
			endRef := now
			if stoppedAt.Valid {
				endRef = stoppedAt.Time.UTC()
			} else if completedAt.Valid {
				endRef = completedAt.Time.UTC()
			}
			elapsed := int64(endRef.Sub(ft).Seconds())
			if elapsed < 0 {
				elapsed = 0
			}
			tu.TimeElapsedSeconds = elapsed
		}
		if lastProgressAt.Valid {
			lp := lastProgressAt.Time.UTC()
			tu.LastProgressAt = &lp
		}
		if stoppedAt.Valid {
			st := stoppedAt.Time.UTC()
			tu.StoppedAt = &st
		}
		if len(effBudgetRaw) > 0 {
			var tb TaskBudget
			if err := json.Unmarshal(effBudgetRaw, &tb); err != nil {
				return nil, fmt.Errorf("decode task %d effective_budget: %w", tu.TaskID, err)
			}
			tu.EffectiveBudget = &tb
			if tb.TimeSeconds > 0 {
				rem := tb.TimeSeconds - tu.TimeElapsedSeconds
				if rem < 0 {
					rem = 0
				}
				tu.TimeRemainingSeconds = &rem
			}
			if tb.MaxTokens > 0 {
				rem := tb.MaxTokens - (tu.TokensConsumed + tu.TokensReserved)
				if rem < 0 {
					rem = 0
				}
				tu.TokensRemaining = &rem
			}
			if tb.MaxCostUSD > 0 {
				rem := tb.MaxCostUSD - (tu.CostConsumed + tu.CostReserved)
				if rem < 0 {
					rem = 0
				}
				tu.CostRemaining = &rem
			}
		}
		if len(effStagnationRaw) > 0 {
			var sg Stagnation
			if err := json.Unmarshal(effStagnationRaw, &sg); err != nil {
				return nil, fmt.Errorf("decode task %d effective_stagnation: %w", tu.TaskID, err)
			}
			tu.EffectiveStagnation = &sg
		}
		tu.ObservedRequestsApprox = reqApproxByTask[tu.TaskID]
		usage.Tasks = append(usage.Tasks, tu)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return usage, nil
}
