package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const maxCampaignBodyBytes = 256 << 10 // 256 KiB

type nonNullPatchField[T any] struct {
	Set   bool
	Value T
}

func (p *nonNullPatchField[T]) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		return &db.ValidationError{Message: "field cannot be null"}
	}
	var v T
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		if errors.Is(err, db.ErrValidation) {
			return err
		}
		return &db.ValidationError{Message: err.Error()}
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return &db.ValidationError{Message: "unexpected trailing data"}
	}
	p.Set = true
	p.Value = v
	return nil
}

type nullableStringSliceField struct {
	Set   bool
	Value *[]string
}

func (p *nullableStringSliceField) UnmarshalJSON(data []byte) error {
	p.Set = true
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		p.Value = nil
		return nil
	}
	var s []string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return &db.ValidationError{Message: "allowed_methods must be an array of strings or null"}
	}
	if s == nil {
		s = []string{}
	}
	p.Value = &s
	return nil
}

// decodeCampaignJSON reads a request body capped at 256 KiB (returning 413 on
// overflow) and strictly decodes a single JSON object with DisallowUnknownFields
// (returning 400 on malformed JSON, unknown fields, type mismatches, or trailing data).
func decodeCampaignJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Body == nil {
		writeErr(w, http.StatusBadRequest, "request body is required")
		return false
	}
	limited := http.MaxBytesReader(w, r.Body, maxCampaignBodyBytes)
	raw, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
			return false
		}
		writeErr(w, http.StatusBadRequest, "failed to read request body: "+err.Error())
		return false
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		writeErr(w, http.StatusBadRequest, "request body is required")
		return false
	}
	if trimmed[0] != '{' {
		writeErr(w, http.StatusBadRequest, "request body must be a JSON object")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, db.ErrValidation) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return false
		}
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return false
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "invalid JSON: unexpected trailing data")
		return false
	}
	return true
}

func parsePositivePathID(w http.ResponseWriter, r *http.Request, param string) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(param), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return 0, false
	}
	return id, true
}

func parseListPaginationParams(w http.ResponseWriter, r *http.Request) (limit, offset int, ok bool) {
	q := r.URL.Query()
	limit = db.DefaultCampaignListLimit
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 || v > db.MaxCampaignListLimit {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("limit must be an integer between 1 and %d", db.MaxCampaignListLimit))
			return 0, 0, false
		}
		limit = v
	}
	offset = 0
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			writeErr(w, http.StatusBadRequest, "offset must be an integer >= 0")
			return 0, 0, false
		}
		offset = v
	}
	return limit, offset, true
}

func parseOptionalPositiveInt64Query(w http.ResponseWriter, r *http.Request, name string) (*int64, bool) {
	raw := strings.TrimSpace(r.URL.Query().Get(name))
	if raw == "" {
		return nil, true
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v <= 0 {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("%s must be a positive integer", name))
		return nil, false
	}
	return &v, true
}

func writeCampaignDBErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrValidation):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, db.ErrNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, db.ErrConflict):
		writeErr(w, http.StatusConflict, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

// =====================================================================
// Programs: /api/programs, /api/programs/{id}
// =====================================================================

func (s *Server) listPrograms(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	limit, offset, ok := parseListPaginationParams(w, r)
	if !ok {
		return
	}
	companyID, ok := parseOptionalPositiveInt64Query(w, r, "company_id")
	if !ok {
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	if status != "" && status != db.ProgramStatusActive && status != db.ProgramStatusArchived {
		writeErr(w, http.StatusBadRequest, "status must be active or archived")
		return
	}

	items, total, err := pg.ListPrograms(db.ProgramListFilter{
		Status:    status,
		CompanyID: companyID,
		Limit:     limit,
		Offset:    offset,
	})
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"programs": items,
		"total":    total,
	})
}

func (s *Server) createProgram(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		CompanyID   int64  `json:"company_id"`
		Name        string `json:"name"`
		Description string `json:"description"`
		Status      string `json:"status"`
	}
	if !decodeCampaignJSON(w, r, &req) {
		return
	}
	prog, err := pg.CreateProgram(db.ProgramCreateInput{
		CompanyID:   req.CompanyID,
		Name:        req.Name,
		Description: req.Description,
		Status:      req.Status,
	})
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, prog)
}

func (s *Server) getProgram(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	prog, err := pg.GetProgram(id)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, prog)
}

func (s *Server) updateProgram(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	var req struct {
		Name        nonNullPatchField[string] `json:"name"`
		Description nonNullPatchField[string] `json:"description"`
		Status      nonNullPatchField[string] `json:"status"`
	}
	if !decodeCampaignJSON(w, r, &req) {
		return
	}
	var patch db.ProgramPatch
	if req.Name.Set {
		patch.Name = &req.Name.Value
	}
	if req.Description.Set {
		patch.Description = &req.Description.Value
	}
	if req.Status.Set {
		patch.Status = &req.Status.Value
	}
	prog, err := pg.UpdateProgram(id, patch)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, prog)
}

func (s *Server) deleteProgram(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	if err := pg.DeleteProgram(id); err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// =====================================================================
// Policies: /api/programs/{id}/policies, /api/policies/{id}
// =====================================================================

func (s *Server) listProgramPolicies(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	programID, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	limit, offset, ok := parseListPaginationParams(w, r)
	if !ok {
		return
	}
	items, total, err := pg.ListPoliciesByProgram(programID, limit, offset)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"policies": items,
		"total":    total,
	})
}

func (s *Server) createPolicy(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	programID, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	var req struct {
		Name               string                                   `json:"name"`
		Exclusions         []db.PolicyExclusion                     `json:"exclusions"`
		RateLimits         []db.RateLimitRule                       `json:"rate_limits"`
		Window             nonNullPatchField[db.PolicyWindow]       `json:"window"`
		AllowedMethods     nullableStringSliceField                 `json:"allowed_methods"`
		TestAccounts       []db.TestAccount                         `json:"test_accounts"`
		SeverityRubric     nonNullPatchField[db.SeverityRubric]     `json:"severity_rubric"`
		KnownIssues        []db.KnownIssue                          `json:"known_issues"`
		SubmissionTemplate nonNullPatchField[db.SubmissionTemplate] `json:"submission_template"`
	}
	if !decodeCampaignJSON(w, r, &req) {
		return
	}
	in := db.PolicyInput{
		Name:           req.Name,
		Exclusions:     req.Exclusions,
		RateLimits:     req.RateLimits,
		AllowedMethods: req.AllowedMethods.Value,
		TestAccounts:   req.TestAccounts,
		KnownIssues:    req.KnownIssues,
	}
	if req.Window.Set {
		in.Window = &req.Window.Value
	}
	if req.SeverityRubric.Set {
		in.SeverityRubric = req.SeverityRubric.Value
	}
	if req.SubmissionTemplate.Set {
		in.SubmissionTemplate = req.SubmissionTemplate.Value
	}
	pol, err := pg.CreatePolicy(programID, in)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, pol)
}

func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	pol, err := pg.GetPolicy(id)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, pol)
}

func (s *Server) updatePolicy(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	var req struct {
		Name               nonNullPatchField[string]                `json:"name"`
		Exclusions         nonNullPatchField[[]db.PolicyExclusion]  `json:"exclusions"`
		RateLimits         nonNullPatchField[[]db.RateLimitRule]    `json:"rate_limits"`
		Window             nonNullPatchField[db.PolicyWindow]       `json:"window"`
		AllowedMethods     nullableStringSliceField                 `json:"allowed_methods"`
		TestAccounts       nonNullPatchField[[]db.TestAccount]      `json:"test_accounts"`
		SeverityRubric     nonNullPatchField[db.SeverityRubric]     `json:"severity_rubric"`
		KnownIssues        nonNullPatchField[[]db.KnownIssue]       `json:"known_issues"`
		SubmissionTemplate nonNullPatchField[db.SubmissionTemplate] `json:"submission_template"`
	}
	if !decodeCampaignJSON(w, r, &req) {
		return
	}
	var patch db.PolicyPatch
	if req.Name.Set {
		patch.Name = &req.Name.Value
	}
	if req.Exclusions.Set {
		patch.Exclusions = &req.Exclusions.Value
	}
	if req.RateLimits.Set {
		patch.RateLimits = &req.RateLimits.Value
	}
	if req.Window.Set {
		patch.Window = &req.Window.Value
	}
	if req.AllowedMethods.Set {
		patch.AllowedMethodsSet = true
		patch.AllowedMethods = req.AllowedMethods.Value
	}
	if req.TestAccounts.Set {
		patch.TestAccounts = &req.TestAccounts.Value
	}
	if req.SeverityRubric.Set {
		patch.SeverityRubric = &req.SeverityRubric.Value
	}
	if req.KnownIssues.Set {
		patch.KnownIssues = &req.KnownIssues.Value
	}
	if req.SubmissionTemplate.Set {
		patch.SubmissionTemplate = &req.SubmissionTemplate.Value
	}

	pol, err := pg.UpdatePolicy(id, patch)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, pol)
}

func (s *Server) deletePolicy(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	if err := pg.DeletePolicy(id); err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// =====================================================================
// Campaigns: /api/campaigns, /api/campaigns/{id}, /api/campaigns/{id}/usage
// =====================================================================

func (s *Server) listCampaigns(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	limit, offset, ok := parseListPaginationParams(w, r)
	if !ok {
		return
	}
	programID, ok := parseOptionalPositiveInt64Query(w, r, "program_id")
	if !ok {
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	if status != "" && status != db.CampaignStatusActive && status != db.CampaignStatusArchived {
		writeErr(w, http.StatusBadRequest, "status must be active or archived")
		return
	}

	items, total, err := pg.ListCampaigns(db.CampaignListFilter{
		ProgramID: programID,
		Status:    status,
		Limit:     limit,
		Offset:    offset,
	})
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"campaigns": items,
		"total":     total,
	})
}

func (s *Server) createCampaign(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		ProgramID         int64                            `json:"program_id"`
		PolicyID          int64                            `json:"policy_id"`
		Name              string                           `json:"name"`
		Description       string                           `json:"description"`
		Status            string                           `json:"status"`
		Budget            nonNullPatchField[db.Budget]     `json:"budget"`
		DefaultTaskBudget nonNullPatchField[db.TaskBudget] `json:"default_task_budget"`
		DefaultStagnation nonNullPatchField[db.Stagnation] `json:"default_stagnation"`
	}
	if !decodeCampaignJSON(w, r, &req) {
		return
	}
	if !req.Budget.Set {
		writeErr(w, http.StatusBadRequest, "budget is required")
		return
	}
	in := db.CampaignCreateInput{
		ProgramID:   req.ProgramID,
		PolicyID:    req.PolicyID,
		Name:        req.Name,
		Description: req.Description,
		Status:      req.Status,
		Budget:      req.Budget.Value,
	}
	if req.DefaultTaskBudget.Set {
		in.DefaultTaskBudget = &req.DefaultTaskBudget.Value
	}
	if req.DefaultStagnation.Set {
		in.DefaultStagnation = &req.DefaultStagnation.Value
	}
	camp, err := pg.CreateCampaign(in)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, camp)
}

func (s *Server) getCampaign(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	camp, err := pg.GetCampaign(id)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, camp)
}

func (s *Server) updateCampaign(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	var req struct {
		PolicyID          nonNullPatchField[int64]         `json:"policy_id"`
		Name              nonNullPatchField[string]        `json:"name"`
		Description       nonNullPatchField[string]        `json:"description"`
		Status            nonNullPatchField[string]        `json:"status"`
		Budget            nonNullPatchField[db.Budget]     `json:"budget"`
		DefaultTaskBudget nonNullPatchField[db.TaskBudget] `json:"default_task_budget"`
		DefaultStagnation nonNullPatchField[db.Stagnation] `json:"default_stagnation"`
	}
	if !decodeCampaignJSON(w, r, &req) {
		return
	}
	var patch db.CampaignPatch
	if req.PolicyID.Set {
		patch.PolicyID = &req.PolicyID.Value
	}
	if req.Name.Set {
		patch.Name = &req.Name.Value
	}
	if req.Description.Set {
		patch.Description = &req.Description.Value
	}
	if req.Status.Set {
		patch.Status = &req.Status.Value
	}
	if req.Budget.Set {
		patch.Budget = &req.Budget.Value
	}
	if req.DefaultTaskBudget.Set {
		patch.DefaultTaskBudget = &req.DefaultTaskBudget.Value
	}
	if req.DefaultStagnation.Set {
		patch.DefaultStagnation = &req.DefaultStagnation.Value
	}
	camp, err := pg.UpdateCampaign(id, patch)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, camp)
}

func (s *Server) deleteCampaign(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	if err := pg.DeleteCampaign(id); err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) getCampaignUsage(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	usage, err := pg.GetCampaignUsage(id)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, usage)
}
