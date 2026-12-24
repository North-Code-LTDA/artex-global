package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const maxCreateTaskBodyBytes = 1 << 20 // 1 MiB (SPEC RNF-04)

// nullableInt64Field distinguishes an omitted JSON key from explicit null or an
// integer value when decoding PATCH/PUT payloads such as PUT /api/tasks/{id}/campaign.
type nullableInt64Field struct {
	Set   bool
	Value *int64
}

func (p *nullableInt64Field) UnmarshalJSON(data []byte) error {
	p.Set = true
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		p.Value = nil
		return nil
	}
	var v int64
	if err := json.Unmarshal(trimmed, &v); err != nil {
		return &db.ValidationError{Message: "campaign_id must be an integer or null"}
	}
	p.Value = &v
	return nil
}

// validateCreateTaskCampaignFields enforces the campaign_enabled feature flag
// gate and validates engagement_mode before any database write occurs.
func (s *Server) validateCreateTaskCampaignFields(req *createTaskReq) error {
	mode := strings.TrimSpace(req.EngagementMode)
	if !s.campaignEnabled() {
		if mode != "" && mode != db.EngagementModePentest {
			return &db.ValidationError{Message: "campaign features are disabled: engagement_mode must be pentest"}
		}
		if req.CampaignID != nil || req.CampaignTaskBudget != nil || req.CampaignStagnation != nil {
			return &db.ValidationError{Message: "campaign features are disabled: campaign fields are not allowed"}
		}
		return nil
	}
	if _, err := db.NormalizeEngagementMode(mode); err != nil {
		return err
	}
	return nil
}

// updateTaskCampaign handles PUT /api/tasks/{id}/campaign (pre-start edit of
// engagement_mode, campaign_id, campaign_task_budget, and campaign_stagnation).
func (s *Server) updateTaskCampaign(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}

	var req struct {
		EngagementMode     nonNullPatchField[string]             `json:"engagement_mode"`
		CampaignID         nullableInt64Field                    `json:"campaign_id"`
		CampaignTaskBudget nonNullPatchField[db.TaskBudgetPatch] `json:"campaign_task_budget"`
		CampaignStagnation nonNullPatchField[db.StagnationPatch] `json:"campaign_stagnation"`
	}
	if !decodeCampaignJSON(w, r, &req) {
		return
	}

	var patch db.TaskEngagementPatch
	if req.EngagementMode.Set {
		patch.EngagementMode = &req.EngagementMode.Value
	}
	if req.CampaignID.Set {
		patch.CampaignIDSet = true
		patch.CampaignID = req.CampaignID.Value
	}
	if req.CampaignTaskBudget.Set {
		patch.TaskBudgetOverride = &req.CampaignTaskBudget.Value
	}
	if req.CampaignStagnation.Set {
		patch.StagnationOverride = &req.CampaignStagnation.Value
	}

	task, err := s.m.UpdateTaskEngagementPreStart(strconv.FormatInt(taskID, 10), patch)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	dto := taskDTO(task, s.resolvedTaskStatus(task))
	archiveBlockers, _ := pg.TaskArchiveBlockers()
	applyTaskArchiveBlocker(&dto, archiveBlockers)
	writeJSON(w, http.StatusOK, dto)
}

// getTaskCampaignState handles GET /api/tasks/{id}/campaign-state.
func (s *Server) getTaskCampaignState(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	view, err := pg.GetTaskCampaignStateView(taskID)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// resumeTaskCampaign handles POST /api/tasks/{id}/campaign/resume.
func (s *Server) resumeTaskCampaign(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	var req struct {
		AdditionalTaskBudget     *db.TaskBudgetPatch `json:"additional_task_budget"`
		AdditionalCampaignBudget *db.TaskBudgetPatch `json:"additional_campaign_budget"`
		Hint                     string              `json:"hint"`
		ResetStagnation          bool                `json:"reset_stagnation"`
	}
	if !decodeCampaignJSON(w, r, &req) {
		return
	}
	in := db.TaskCampaignResumeInput{
		AdditionalTaskBudget:     req.AdditionalTaskBudget,
		AdditionalCampaignBudget: req.AdditionalCampaignBudget,
		Hint:                     req.Hint,
		ResetStagnation:          req.ResetStagnation,
	}
	task, err := s.m.ResumeTaskCampaign(r.Context(), strconv.FormatInt(taskID, 10), in)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	s.engine.clearCampaignStopping(task.ID)
	s.reviveTask(task)
	dto := taskDTO(task, s.resolvedTaskStatus(task))
	archiveBlockers, _ := pg.TaskArchiveBlockers()
	applyTaskArchiveBlocker(&dto, archiveBlockers)
	view, err := pg.GetTaskCampaignStateView(taskID)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"task":           dto,
		"campaign_state": view,
	})
}
