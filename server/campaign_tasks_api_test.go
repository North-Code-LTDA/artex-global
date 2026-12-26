package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// =====================================================================
// Pure unit tests (run without PostgreSQL)
// =====================================================================

func TestNullableInt64FieldUnmarshal(t *testing.T) {
	t.Parallel()

	var payload struct {
		CampaignID nullableInt64Field `json:"campaign_id"`
	}
	// Omitted
	if err := json.Unmarshal([]byte(`{}`), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.CampaignID.Set || payload.CampaignID.Value != nil {
		t.Fatalf("omitted field: got %+v", payload.CampaignID)
	}
	// Explicit null
	if err := json.Unmarshal([]byte(`{"campaign_id":null}`), &payload); err != nil {
		t.Fatal(err)
	}
	if !payload.CampaignID.Set || payload.CampaignID.Value != nil {
		t.Fatalf("null field: got %+v", payload.CampaignID)
	}
	// Positive integer
	if err := json.Unmarshal([]byte(`{"campaign_id":42}`), &payload); err != nil {
		t.Fatal(err)
	}
	if !payload.CampaignID.Set || payload.CampaignID.Value == nil || *payload.CampaignID.Value != 42 {
		t.Fatalf("int field: got %+v", payload.CampaignID)
	}
	// Non-integer string -> ValidationError
	if err := json.Unmarshal([]byte(`{"campaign_id":"42"}`), &payload); !errors.Is(err, db.ErrValidation) {
		t.Fatalf("string campaign_id: want ErrValidation, got %v", err)
	}
}

func TestValidateCreateTaskCampaignFieldsFlagOff(t *testing.T) {
	t.Parallel()

	s := &Server{} // campaignEnabledFlag defaults to false

	// Default / pentest passes when flag is off.
	if err := s.validateCreateTaskCampaignFields(&createTaskReq{}); err != nil {
		t.Fatalf("empty req with flag off: %v", err)
	}
	if err := s.validateCreateTaskCampaignFields(&createTaskReq{EngagementMode: db.EngagementModePentest}); err != nil {
		t.Fatalf("pentest req with flag off: %v", err)
	}

	cid := int64(1)
	sec := int64(60)
	on := true
	rejects := []createTaskReq{
		{EngagementMode: db.EngagementModeBounty},
		{EngagementMode: db.EngagementModeRedteam},
		{EngagementMode: "invalid"},
		{CampaignID: &cid},
		{CampaignTaskBudget: &db.TaskBudgetPatch{TimeSeconds: &sec}},
		{CampaignStagnation: &db.StagnationPatch{Enabled: &on, WindowSeconds: &sec}},
	}
	for i, req := range rejects {
		if err := s.validateCreateTaskCampaignFields(&req); !errors.Is(err, db.ErrValidation) {
			t.Fatalf("case %d (%+v): want ErrValidation, got %v", i, req, err)
		}
	}

	// Route handlers fail closed with 404 before DB access when flag is off.
	for _, tc := range []struct {
		name string
		fn   http.HandlerFunc
		req  *http.Request
	}{
		{"PUT campaign", s.updateTaskCampaign, httptest.NewRequest(http.MethodPut, "/api/tasks/1/campaign", strings.NewReader(`{}`))},
		{"GET campaign-state", s.getTaskCampaignState, httptest.NewRequest(http.MethodGet, "/api/tasks/1/campaign-state", nil)},
	} {
		rec := httptest.NewRecorder()
		tc.fn(rec, tc.req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s with flag off: status=%d body=%s, want 404", tc.name, rec.Code, rec.Body.String())
		}
	}
}

// =====================================================================
// PostgreSQL + HTTP integration tests (skip without ARTEX_PG_DSN)
// =====================================================================

func TestCampaignTasksAPICreatePreStartEditStateAndFlagGating(t *testing.T) {
	m, err := NewManager(testTempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	prevFlag, hadPrevFlag, _ := m.pg.GetSetting(settingCampaignEnabled)
	defer func() {
		if hadPrevFlag {
			_ = m.pg.SetSetting(settingCampaignEnabled, prevFlag)
		} else {
			_, _ = m.pg.Exec(`DELETE FROM settings WHERE key = $1`, settingCampaignEnabled)
		}
	}()
	_, _ = m.pg.Exec(`DELETE FROM settings WHERE key = $1`, settingCampaignEnabled)

	s := New(context.Background(), m, testTempDir(t), testTempDir(t), testTempDir(t))
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	doRaw := func(method, path string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec
	}
	doJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		var raw []byte
		if body != nil {
			var err error
			raw, err = json.Marshal(body)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
		}
		return doRaw(method, path, raw)
	}

	suffix := time.Now().UnixNano()
	coID, _, err := m.pg.Companies().UpsertCompany(fmt.Sprintf("T5 API Co %d", suffix), "")
	if err != nil {
		t.Fatalf("create company: %v", err)
	}
	prog, err := m.pg.CreateProgram(db.ProgramCreateInput{CompanyID: coID, Name: fmt.Sprintf("T5 API Prog %d", suffix)})
	if err != nil {
		t.Fatalf("create program: %v", err)
	}
	pol, err := m.pg.CreatePolicy(prog.ID, db.PolicyInput{
		Name:       "T5 API Policy",
		Exclusions: []db.PolicyExclusion{{Type: "subdomain", Value: "oos.example.com"}},
	})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}
	campA, err := m.pg.CreateCampaign(db.CampaignCreateInput{
		ProgramID: prog.ID,
		PolicyID:  pol.ID,
		Name:      fmt.Sprintf("T5 API Camp A %d", suffix),
		Budget: db.Budget{
			TimeSeconds: 7200,
			MaxTokens:   500000,
			MaxCostUSD:  20.0,
			Pricing:     db.BudgetPricing{InputUSDPerMillion: 3.0, OutputUSDPerMillion: 15.0},
		},
		DefaultTaskBudget: &db.TaskBudget{TimeSeconds: 1800, MaxTokens: 100000, MaxCostUSD: 5.0},
		DefaultStagnation: &db.Stagnation{Enabled: true, WindowSeconds: 600},
	})
	if err != nil {
		t.Fatalf("create campA: %v", err)
	}
	campArchived, err := m.pg.CreateCampaign(db.CampaignCreateInput{
		ProgramID: prog.ID,
		PolicyID:  pol.ID,
		Name:      fmt.Sprintf("T5 API Camp Archived %d", suffix),
		Status:    db.CampaignStatusArchived,
		Budget:    db.Budget{TimeSeconds: 3600},
	})
	if err != nil {
		t.Fatalf("create campArchived: %v", err)
	}

	var createdTaskIDs []string
	defer func() {
		for _, tid := range createdTaskIDs {
			_, _ = m.pg.Exec(`DELETE FROM tool_usage WHERE task_id = $1`, tid)
			_, _ = m.DeleteTask(tid, DeleteTaskOptions{})
		}
		_, _ = m.pg.Exec(`DELETE FROM campaigns WHERE id IN ($1, $2)`, campA.ID, campArchived.ID)
		_, _ = m.pg.Exec(`DELETE FROM policies WHERE id = $1`, pol.ID)
		_, _ = m.pg.Exec(`DELETE FROM programs WHERE id = $1`, prog.ID)
		_ = m.pg.Companies().DeleteCompany(coID)
	}()

	// --- 1. Flag OFF behavior ---
	if s.campaignEnabled() {
		t.Fatal("expected campaign_enabled=false initially")
	}
	if r := doJSON(http.MethodPut, "/api/tasks/1/campaign", map[string]any{"engagement_mode": "pentest"}); r.Code != http.StatusNotFound {
		t.Fatalf("PUT campaign flag off: status=%d body=%s, want 404", r.Code, r.Body.String())
	}
	if r := doRaw(http.MethodGet, "/api/tasks/1/campaign-state", nil); r.Code != http.StatusNotFound {
		t.Fatalf("GET campaign-state flag off: status=%d body=%s, want 404", r.Code, r.Body.String())
	}
	// POST /api/tasks with campaign fields rejected with 400 when flag is off.
	for _, body := range []map[string]any{
		{"description": "d", "goal": "g", "engagement_mode": "bounty", "campaign_id": campA.ID},
		{"description": "d", "goal": "g", "engagement_mode": "redteam"},
		{"description": "d", "goal": "g", "campaign_id": campA.ID},
		{"description": "d", "goal": "g", "campaign_task_budget": map[string]any{"time_seconds": 60}},
		{"description": "d", "goal": "g", "campaign_stagnation": map[string]any{"enabled": true, "window_seconds": 60}},
	} {
		if r := doJSON(http.MethodPost, "/api/tasks", body); r.Code != http.StatusBadRequest {
			t.Fatalf("POST /api/tasks flag off (%v): status=%d body=%s, want 400", body, r.Code, r.Body.String())
		}
	}
	// Normal pentest POST /api/tasks still succeeds with flag off.
	r := doJSON(http.MethodPost, "/api/tasks", map[string]any{
		"name":        "FlagOff Pentest",
		"description": "normal pentest target",
		"goal":        "check",
	})
	if r.Code != http.StatusCreated {
		t.Fatalf("POST /api/tasks pentest flag off: status=%d body=%s", r.Code, r.Body.String())
	}
	var pentestDTO TaskDTO
	if err := json.Unmarshal(r.Body.Bytes(), &pentestDTO); err != nil {
		t.Fatal(err)
	}
	createdTaskIDs = append(createdTaskIDs, pentestDTO.ID)
	if pentestDTO.EngagementMode != db.EngagementModePentest || pentestDTO.CampaignID != nil {
		t.Fatalf("unexpected pentest DTO: %+v", pentestDTO)
	}

	// GET /api/tasks?campaign_id validation works even with flag off.
	for _, badQuery := range []string{"abc", "0", "-5"} {
		if r := doRaw(http.MethodGet, "/api/tasks?campaign_id="+badQuery, nil); r.Code != http.StatusBadRequest {
			t.Fatalf("GET /api/tasks?campaign_id=%s: status=%d, want 400", badQuery, r.Code)
		}
	}

	// --- 2. Enable flag and test creation ---
	if err := s.setCampaignEnabled(true); err != nil {
		t.Fatalf("enable flag: %v", err)
	}

	// Create bounty task with partial budget override (explicit 0 removes time cap) + stagnation override.
	r = doJSON(http.MethodPost, "/api/tasks", map[string]any{
		"name":            "API Bounty Task",
		"description":     "bounty target",
		"goal":            "continuous hunt",
		"engagement_mode": "bounty",
		"campaign_id":     campA.ID,
		"campaign_task_budget": map[string]any{
			"time_seconds": 0,
			"max_tokens":   50000,
		},
		"campaign_stagnation": map[string]any{
			"window_seconds": 900,
		},
	})
	if r.Code != http.StatusCreated {
		t.Fatalf("POST /api/tasks bounty: status=%d body=%s", r.Code, r.Body.String())
	}
	var bountyDTO TaskDTO
	if err := json.Unmarshal(r.Body.Bytes(), &bountyDTO); err != nil {
		t.Fatal(err)
	}
	createdTaskIDs = append(createdTaskIDs, bountyDTO.ID)
	if bountyDTO.EngagementMode != db.EngagementModeBounty || bountyDTO.CampaignID == nil || *bountyDTO.CampaignID != campA.ID {
		t.Fatalf("unexpected bounty DTO: %+v", bountyDTO)
	}

	// Create pentest & redteam tasks linked to campA (metadata only, no state).
	r = doJSON(http.MethodPost, "/api/tasks", map[string]any{
		"name":            "API Redteam Linked",
		"description":     "redteam target",
		"goal":            "emulate",
		"engagement_mode": "redteam",
		"campaign_id":     campA.ID,
	})
	if r.Code != http.StatusCreated {
		t.Fatalf("POST /api/tasks redteam: status=%d body=%s", r.Code, r.Body.String())
	}
	var redteamDTO TaskDTO
	_ = json.Unmarshal(r.Body.Bytes(), &redteamDTO)
	createdTaskIDs = append(createdTaskIDs, redteamDTO.ID)
	if redteamDTO.EngagementMode != db.EngagementModeRedteam || redteamDTO.CampaignID == nil || *redteamDTO.CampaignID != campA.ID {
		t.Fatalf("unexpected redteam DTO: %+v", redteamDTO)
	}

	// Creation rejections when flag is ON.
	for _, tc := range []struct {
		name string
		body map[string]any
		want int
	}{
		{"invalid mode", map[string]any{"description": "d", "engagement_mode": "other"}, http.StatusBadRequest},
		{"bounty without campaign", map[string]any{"description": "d", "engagement_mode": "bounty"}, http.StatusBadRequest},
		{"bounty archived campaign", map[string]any{"description": "d", "engagement_mode": "bounty", "campaign_id": campArchived.ID}, http.StatusConflict},
		{"pentest with budget", map[string]any{"description": "d", "engagement_mode": "pentest", "campaign_task_budget": map[string]any{"time_seconds": 60}}, http.StatusBadRequest},
		{"bounty with max_requests", map[string]any{"description": "d", "engagement_mode": "bounty", "campaign_id": campA.ID, "campaign_task_budget": map[string]any{"max_requests": 100}}, http.StatusBadRequest},
		{"bounty negative tokens", map[string]any{"description": "d", "engagement_mode": "bounty", "campaign_id": campA.ID, "campaign_task_budget": map[string]any{"max_tokens": -5}}, http.StatusBadRequest},
	} {
		if r := doJSON(http.MethodPost, "/api/tasks", tc.body); r.Code != tc.want {
			t.Fatalf("%s: status=%d body=%s, want %d", tc.name, r.Code, r.Body.String(), tc.want)
		}
	}

	// --- 3. GET /api/tasks?campaign_id filter ---
	r = doRaw(http.MethodGet, fmt.Sprintf("/api/tasks?campaign_id=%d", campA.ID), nil)
	if r.Code != http.StatusOK {
		t.Fatalf("GET /api/tasks?campaign_id: status=%d body=%s", r.Code, r.Body.String())
	}
	var taskList struct {
		Tasks []TaskDTO `json:"tasks"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &taskList); err != nil {
		t.Fatal(err)
	}
	if len(taskList.Tasks) != 2 {
		t.Fatalf("expected 2 tasks linked to campA, got %d: %+v", len(taskList.Tasks), taskList.Tasks)
	}
	for _, item := range taskList.Tasks {
		if item.CampaignID == nil || *item.CampaignID != campA.ID {
			t.Fatalf("filtered list returned unrelated task: %+v", item)
		}
	}

	// --- 4. GET /api/tasks/{id}/campaign-state (bounty + pentest/redteam + soft requests metric) ---
	// Record 25 Bash invocations; soft metric reports 25 and NEVER blocks or sets stop_reason.
	for i := 0; i < 25; i++ {
		if _, err := m.pg.Exec(`INSERT INTO tool_usage(tool_key, agent_key, task_id, exploration_id) VALUES ('Bash', 'worker', $1, $2)`,
			bountyDTO.ID, bountyDTO.ExplorationID); err != nil {
			t.Fatal(err)
		}
	}
	r = doRaw(http.MethodGet, "/api/tasks/"+bountyDTO.ID+"/campaign-state", nil)
	if r.Code != http.StatusOK {
		t.Fatalf("GET bounty campaign-state: status=%d body=%s", r.Code, r.Body.String())
	}
	var bountyState db.TaskCampaignStateView
	if err := json.Unmarshal(r.Body.Bytes(), &bountyState); err != nil {
		t.Fatal(err)
	}
	if !bountyState.Applicable || bountyState.EngagementMode != db.EngagementModeBounty || bountyState.PolicySnapshot == nil || bountyState.PolicySnapshot.Name != "T5 API Policy" {
		t.Fatalf("unexpected bounty state: %+v", bountyState)
	}
	if bountyState.EffectiveBudget == nil || bountyState.EffectiveBudget.TimeSeconds != 0 || bountyState.EffectiveBudget.MaxTokens != 50000 || bountyState.EffectiveBudget.MaxCostUSD != 5.0 {
		t.Fatalf("unexpected effective budget: %+v", bountyState.EffectiveBudget)
	}
	if bountyState.EffectiveStagnation == nil || !bountyState.EffectiveStagnation.Enabled || bountyState.EffectiveStagnation.WindowSeconds != 900 {
		t.Fatalf("unexpected effective stagnation: %+v", bountyState.EffectiveStagnation)
	}
	if bountyState.Usage == nil || bountyState.Usage.Task.TimeRemainingSeconds != nil || bountyState.Usage.Task.TokensRemaining == nil || *bountyState.Usage.Task.TokensRemaining != 50000 {
		t.Fatalf("unexpected task usage: %+v", bountyState.Usage)
	}
	if bountyState.Usage.Task.ObservedRequestsApprox != 25 || bountyState.Usage.Task.ObservedRequestsNote == "" || bountyState.StopReason != "" {
		t.Fatalf("soft requests metric should report 25 without stopping: %+v", bountyState)
	}
	if bountyState.Usage.Campaign.Budget.TimeSeconds != 7200 || bountyState.Usage.Campaign.TokensRemaining == nil || *bountyState.Usage.Campaign.TokensRemaining != 500000 {
		t.Fatalf("unexpected campaign usage: %+v", bountyState.Usage.Campaign)
	}

	// Pentest & redteam return applicable=false.
	r = doRaw(http.MethodGet, "/api/tasks/"+pentestDTO.ID+"/campaign-state", nil)
	if r.Code != http.StatusOK {
		t.Fatalf("GET pentest campaign-state: status=%d body=%s", r.Code, r.Body.String())
	}
	var pState db.TaskCampaignStateView
	_ = json.Unmarshal(r.Body.Bytes(), &pState)
	if pState.Applicable || pState.EngagementMode != db.EngagementModePentest || pState.CampaignID != nil || pState.Usage != nil {
		t.Fatalf("unexpected pentest campaign-state: %+v", pState)
	}

	r = doRaw(http.MethodGet, "/api/tasks/"+redteamDTO.ID+"/campaign-state", nil)
	if r.Code != http.StatusOK {
		t.Fatalf("GET redteam campaign-state: status=%d body=%s", r.Code, r.Body.String())
	}
	var rState db.TaskCampaignStateView
	_ = json.Unmarshal(r.Body.Bytes(), &rState)
	if rState.Applicable || rState.EngagementMode != db.EngagementModeRedteam || rState.CampaignID == nil || *rState.CampaignID != campA.ID {
		t.Fatalf("unexpected redteam campaign-state: %+v", rState)
	}

	// Missing task -> 404; invalid id -> 400.
	if r := doRaw(http.MethodGet, "/api/tasks/999999999/campaign-state", nil); r.Code != http.StatusNotFound {
		t.Fatalf("missing task campaign-state: status=%d, want 404", r.Code)
	}
	if r := doRaw(http.MethodGet, "/api/tasks/not-a-num/campaign-state", nil); r.Code != http.StatusBadRequest {
		t.Fatalf("invalid task id campaign-state: status=%d, want 400", r.Code)
	}

	// GET /api/campaigns/{id}/usage includes per-task state for tasks created via POST /api/tasks.
	r = doRaw(http.MethodGet, fmt.Sprintf("/api/campaigns/%d/usage", campA.ID), nil)
	if r.Code != http.StatusOK {
		t.Fatalf("GET /api/campaigns/%d/usage: status=%d body=%s", campA.ID, r.Code, r.Body.String())
	}
	var campUsage db.CampaignUsage
	if err := json.Unmarshal(r.Body.Bytes(), &campUsage); err != nil {
		t.Fatal(err)
	}
	if campUsage.ObservedRequestsApprox != 25 || len(campUsage.Tasks) != 2 {
		t.Fatalf("unexpected campaign usage: %+v", campUsage)
	}

	// --- 5. PUT /api/tasks/{id}/campaign pre-start edits ---
	// Empty object -> 400; unknown field -> 400; oversized body -> 413.
	if r := doJSON(http.MethodPut, "/api/tasks/"+pentestDTO.ID+"/campaign", map[string]any{}); r.Code != http.StatusBadRequest {
		t.Fatalf("PUT empty patch: status=%d, want 400", r.Code)
	}
	if r := doJSON(http.MethodPut, "/api/tasks/"+pentestDTO.ID+"/campaign", map[string]any{"unknown": true}); r.Code != http.StatusBadRequest {
		t.Fatalf("PUT unknown field: status=%d, want 400", r.Code)
	}
	oversized := fmt.Sprintf(`{"engagement_mode":"%s"}`, strings.Repeat("a", maxCampaignBodyBytes+1024))
	if r := doRaw(http.MethodPut, "/api/tasks/"+pentestDTO.ID+"/campaign", []byte(oversized)); r.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("PUT oversized body: status=%d, want 413", r.Code)
	}

	// Pre-start transition: pentest -> bounty creates task_campaign_state and updates live TaskDTO!
	r = doJSON(http.MethodPut, "/api/tasks/"+pentestDTO.ID+"/campaign", map[string]any{
		"engagement_mode": "bounty",
		"campaign_id":     campA.ID,
		"campaign_task_budget": map[string]any{
			"time_seconds": 600,
		},
	})
	if r.Code != http.StatusOK {
		t.Fatalf("PUT pentest->bounty: status=%d body=%s", r.Code, r.Body.String())
	}
	var upgradedDTO TaskDTO
	_ = json.Unmarshal(r.Body.Bytes(), &upgradedDTO)
	if upgradedDTO.EngagementMode != db.EngagementModeBounty || upgradedDTO.CampaignID == nil || *upgradedDTO.CampaignID != campA.ID {
		t.Fatalf("unexpected DTO after pentest->bounty: %+v", upgradedDTO)
	}
	// GET /api/tasks/{id} reflects updated in-memory Task handle.
	r = doRaw(http.MethodGet, "/api/tasks/"+pentestDTO.ID, nil)
	var liveDTO TaskDTO
	_ = json.Unmarshal(r.Body.Bytes(), &liveDTO)
	if liveDTO.EngagementMode != db.EngagementModeBounty || liveDTO.CampaignID == nil || *liveDTO.CampaignID != campA.ID {
		t.Fatalf("GET /api/tasks/%s did not reflect live update: %+v", pentestDTO.ID, liveDTO)
	}
	// State exists now.
	r = doRaw(http.MethodGet, "/api/tasks/"+pentestDTO.ID+"/campaign-state", nil)
	var upgradedState db.TaskCampaignStateView
	_ = json.Unmarshal(r.Body.Bytes(), &upgradedState)
	if !upgradedState.Applicable || upgradedState.EffectiveBudget == nil || upgradedState.EffectiveBudget.TimeSeconds != 600 || upgradedState.EffectiveBudget.MaxTokens != 100000 {
		t.Fatalf("unexpected state after pentest->bounty: %+v", upgradedState)
	}

	// Bounty -> campaign_id: null rejected with 400.
	if r := doRaw(http.MethodPut, "/api/tasks/"+pentestDTO.ID+"/campaign", []byte(`{"campaign_id":null}`)); r.Code != http.StatusBadRequest {
		t.Fatalf("PUT bounty campaign_id=null: status=%d body=%s, want 400", r.Code, r.Body.String())
	}

	// Bounty -> pentest with campaign_id=null removes state and clears campaign_id.
	r = doRaw(http.MethodPut, "/api/tasks/"+pentestDTO.ID+"/campaign", []byte(`{"engagement_mode":"pentest","campaign_id":null}`))
	if r.Code != http.StatusOK {
		t.Fatalf("PUT bounty->pentest null: status=%d body=%s", r.Code, r.Body.String())
	}
	var downgradedDTO TaskDTO
	_ = json.Unmarshal(r.Body.Bytes(), &downgradedDTO)
	if downgradedDTO.EngagementMode != db.EngagementModePentest || downgradedDTO.CampaignID != nil {
		t.Fatalf("unexpected DTO after bounty->pentest null: %+v", downgradedDTO)
	}
	r = doRaw(http.MethodGet, "/api/tasks/"+pentestDTO.ID+"/campaign-state", nil)
	var downgradedState db.TaskCampaignStateView
	_ = json.Unmarshal(r.Body.Bytes(), &downgradedState)
	if downgradedState.Applicable || downgradedState.CampaignID != nil {
		t.Fatalf("expected applicable=false after bounty->pentest: %+v", downgradedState)
	}

	// After first_run_at is stamped -> PUT returns 409 Conflict!
	if _, err := m.StampTaskFirstRun(bountyDTO.ID); err != nil {
		t.Fatalf("StampTaskFirstRun: %v", err)
	}
	if r := doJSON(http.MethodPut, "/api/tasks/"+bountyDTO.ID+"/campaign", map[string]any{
		"engagement_mode": "pentest",
	}); r.Code != http.StatusConflict {
		t.Fatalf("PUT after first_run_at: status=%d body=%s, want 409", r.Code, r.Body.String())
	}

	// --- 6. Disable flag again: new routes 404, POST bounty 400, existing bounty task stays readable ---
	if err := s.setCampaignEnabled(false); err != nil {
		t.Fatalf("disable flag: %v", err)
	}
	if r := doRaw(http.MethodGet, "/api/tasks/"+bountyDTO.ID+"/campaign-state", nil); r.Code != http.StatusNotFound {
		t.Fatalf("GET campaign-state after disable: status=%d, want 404", r.Code)
	}
	if r := doJSON(http.MethodPut, "/api/tasks/"+pentestDTO.ID+"/campaign", map[string]any{"engagement_mode": "pentest"}); r.Code != http.StatusNotFound {
		t.Fatalf("PUT campaign after disable: status=%d, want 404", r.Code)
	}
	if r := doJSON(http.MethodPost, "/api/tasks", map[string]any{"description": "d", "engagement_mode": "bounty", "campaign_id": campA.ID}); r.Code != http.StatusBadRequest {
		t.Fatalf("POST bounty after disable: status=%d, want 400", r.Code)
	}
	// Existing bounty task remains readable via GET /api/tasks/{id} and GET /api/tasks?campaign_id=...
	r = doRaw(http.MethodGet, "/api/tasks/"+bountyDTO.ID, nil)
	if r.Code != http.StatusOK {
		t.Fatalf("GET existing bounty task with flag off: status=%d body=%s", r.Code, r.Body.String())
	}
	var readableDTO TaskDTO
	_ = json.Unmarshal(r.Body.Bytes(), &readableDTO)
	if readableDTO.EngagementMode != db.EngagementModeBounty || readableDTO.CampaignID == nil || *readableDTO.CampaignID != campA.ID {
		t.Fatalf("existing bounty task lost fields when flag off: %+v", readableDTO)
	}
	r = doRaw(http.MethodGet, fmt.Sprintf("/api/tasks?campaign_id=%d", campA.ID), nil)
	if r.Code != http.StatusOK {
		t.Fatalf("GET /api/tasks?campaign_id with flag off: status=%d body=%s", r.Code, r.Body.String())
	}
	var listFlagOff struct {
		Tasks []TaskDTO `json:"tasks"`
	}
	_ = json.Unmarshal(r.Body.Bytes(), &listFlagOff)
	if len(listFlagOff.Tasks) != 2 {
		t.Fatalf("expected 2 campaign tasks still readable with flag off, got %d", len(listFlagOff.Tasks))
	}
}
