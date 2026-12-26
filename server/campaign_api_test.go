package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestCampaignAPICRUDValidationConflictsAndUsage(t *testing.T) {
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

	s := New(context.Background(), m, testTempDir(t), testTempDir(t), testTempDir(t))
	if err := s.setCampaignEnabled(true); err != nil {
		t.Fatalf("enable campaign flag: %v", err)
	}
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
				t.Fatalf("marshal request: %v", err)
			}
		}
		return doRaw(method, path, raw)
	}

	suffix := time.Now().UnixNano()
	companyA, _, err := m.pg.Companies().UpsertCompany(fmt.Sprintf("APICo A %d", suffix), "")
	if err != nil {
		t.Fatalf("create companyA: %v", err)
	}
	companyB, _, err := m.pg.Companies().UpsertCompany(fmt.Sprintf("APICo B %d", suffix), "")
	if err != nil {
		t.Fatalf("create companyB: %v", err)
	}

	var taskIDs, campIDs, polIDs, progIDs []int64
	defer func() {
		for _, tid := range taskIDs {
			_, _ = m.pg.Exec(`DELETE FROM tool_usage WHERE task_id = $1`, tid)
			_, _ = m.pg.Exec(`DELETE FROM task_campaign_state WHERE task_id = $1`, tid)
			_, _ = m.pg.Exec(`DELETE FROM tasks WHERE id = $1`, tid)
		}
		for _, cid := range campIDs {
			_, _ = m.pg.Exec(`DELETE FROM campaigns WHERE id = $1`, cid)
		}
		for _, pid := range polIDs {
			_, _ = m.pg.Exec(`DELETE FROM policies WHERE id = $1`, pid)
		}
		for _, prid := range progIDs {
			_, _ = m.pg.Exec(`DELETE FROM programs WHERE id = $1`, prid)
		}
		_ = m.pg.Companies().DeleteCompany(companyA)
		_ = m.pg.Companies().DeleteCompany(companyB)
	}()

	// --- 1. Body size > 256 KiB -> 413 ---
	oversized := fmt.Sprintf(`{"company_id":%d,"name":"Big","description":"%s"}`, companyA, strings.Repeat("x", maxCampaignBodyBytes+1024))
	if r := doRaw(http.MethodPost, "/api/programs", []byte(oversized)); r.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status=%d body=%s, want 413", r.Code, r.Body.String())
	}

	// --- 2. Programs CRUD + Company FK 409 ---
	// Invalid JSON / unknown field / missing company -> 400.
	if r := doRaw(http.MethodPost, "/api/programs", []byte(`{bad json`)); r.Code != http.StatusBadRequest {
		t.Fatalf("bad json status=%d, want 400", r.Code)
	}
	if r := doJSON(http.MethodPost, "/api/programs", map[string]any{"company_id": companyA, "name": "P", "unknown": 1}); r.Code != http.StatusBadRequest {
		t.Fatalf("unknown field status=%d, want 400", r.Code)
	}
	if r := doJSON(http.MethodPost, "/api/programs", map[string]any{"company_id": 999999999, "name": "MissingCo"}); r.Code != http.StatusBadRequest {
		t.Fatalf("missing company status=%d body=%s, want 400", r.Code, r.Body.String())
	}

	// Create Program A (201).
	r := doJSON(http.MethodPost, "/api/programs", map[string]any{
		"company_id":  companyA,
		"name":        fmt.Sprintf("API Program A %d", suffix),
		"description": "Primary",
	})
	if r.Code != http.StatusCreated {
		t.Fatalf("POST /api/programs status=%d body=%s", r.Code, r.Body.String())
	}
	var progA db.Program
	if err := json.Unmarshal(r.Body.Bytes(), &progA); err != nil {
		t.Fatal(err)
	}
	progIDs = append(progIDs, progA.ID)

	// Create Program B (201).
	r = doJSON(http.MethodPost, "/api/programs", map[string]any{
		"company_id": companyB,
		"name":       fmt.Sprintf("API Program B %d", suffix),
	})
	if r.Code != http.StatusCreated {
		t.Fatalf("POST /api/programs B status=%d body=%s", r.Code, r.Body.String())
	}
	var progB db.Program
	_ = json.Unmarshal(r.Body.Bytes(), &progB)
	progIDs = append(progIDs, progB.ID)

	// DELETE /api/companies/{id} with linked program -> 409 Conflict!
	if r := doRaw(http.MethodDelete, fmt.Sprintf("/api/companies/%d", companyA), []byte(`{}`)); r.Code != http.StatusConflict {
		t.Fatalf("DELETE /api/companies/%d with program status=%d body=%s, want 409", companyA, r.Code, r.Body.String())
	}

	// GET /api/programs list + filter validation.
	if r := doRaw(http.MethodGet, "/api/programs?status=bogus", nil); r.Code != http.StatusBadRequest {
		t.Fatalf("invalid status filter: status=%d, want 400", r.Code)
	}
	if r := doRaw(http.MethodGet, "/api/programs?limit=501", nil); r.Code != http.StatusBadRequest {
		t.Fatalf("limit>500: status=%d, want 400", r.Code)
	}
	if r := doRaw(http.MethodGet, "/api/programs?offset=-1", nil); r.Code != http.StatusBadRequest {
		t.Fatalf("offset<0: status=%d, want 400", r.Code)
	}
	r = doRaw(http.MethodGet, fmt.Sprintf("/api/programs?company_id=%d&status=active&limit=10&offset=0", companyA), nil)
	if r.Code != http.StatusOK {
		t.Fatalf("GET /api/programs status=%d body=%s", r.Code, r.Body.String())
	}
	var progList struct {
		Programs []db.Program `json:"programs"`
		Total    int          `json:"total"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &progList); err != nil || progList.Total != 1 || len(progList.Programs) != 1 || progList.Programs[0].ID != progA.ID {
		t.Fatalf("unexpected program list: %+v (err=%v)", progList, err)
	}

	// GET /api/programs/999999999 -> 404; invalid id -> 400.
	if r := doRaw(http.MethodGet, "/api/programs/999999999", nil); r.Code != http.StatusNotFound {
		t.Fatalf("missing program status=%d, want 404", r.Code)
	}
	if r := doRaw(http.MethodGet, "/api/programs/not-a-number", nil); r.Code != http.StatusBadRequest {
		t.Fatalf("invalid program id status=%d, want 400", r.Code)
	}

	// PATCH /api/programs/{id} rejects company_id change (unknown field -> 400) and archived edit (409).
	if r := doJSON(http.MethodPatch, fmt.Sprintf("/api/programs/%d", progA.ID), map[string]any{"company_id": companyB}); r.Code != http.StatusBadRequest {
		t.Fatalf("PATCH program company_id status=%d, want 400", r.Code)
	}
	if r := doJSON(http.MethodPatch, fmt.Sprintf("/api/programs/%d", progA.ID), map[string]any{"status": "archived"}); r.Code != http.StatusOK {
		t.Fatalf("archive program status=%d body=%s", r.Code, r.Body.String())
	}
	if r := doJSON(http.MethodPatch, fmt.Sprintf("/api/programs/%d", progA.ID), map[string]any{"name": "Cannot Edit"}); r.Code != http.StatusConflict {
		t.Fatalf("edit archived program status=%d, want 409", r.Code)
	}
	if r := doJSON(http.MethodPatch, fmt.Sprintf("/api/programs/%d", progA.ID), map[string]any{"status": "active"}); r.Code != http.StatusOK {
		t.Fatalf("reactivate program status=%d body=%s", r.Code, r.Body.String())
	}

	// --- 3. Policies CRUD, no scope, no secrets in test_accounts ---
	// Positive scope field rejected -> 400.
	if r := doJSON(http.MethodPost, fmt.Sprintf("/api/programs/%d/policies", progA.ID), map[string]any{
		"name":  "HasScope",
		"scope": []string{"example.com"},
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("policy with scope field status=%d, want 400", r.Code)
	}
	// Secret keys in test_accounts rejected -> 400 and nothing persisted.
	for _, secretKey := range []string{"password", "token", "cookie", "secret", "api_key", "credential"} {
		r := doJSON(http.MethodPost, fmt.Sprintf("/api/programs/%d/policies", progA.ID), map[string]any{
			"name": "SecretLeak",
			"test_accounts": []map[string]any{
				{"label": "qa", "identifier": "qa@example.com", secretKey: "leaked-value"},
			},
		})
		if r.Code != http.StatusBadRequest {
			t.Fatalf("test_account with %q: status=%d body=%s, want 400", secretKey, r.Code, r.Body.String())
		}
	}
	// Verify none of the rejected secret policies were persisted.
	r = doRaw(http.MethodGet, fmt.Sprintf("/api/programs/%d/policies", progA.ID), nil)
	if r.Code != http.StatusOK {
		t.Fatalf("list policies status=%d", r.Code)
	}
	var emptyPolList struct {
		Policies []db.Policy `json:"policies"`
		Total    int         `json:"total"`
	}
	_ = json.Unmarshal(r.Body.Bytes(), &emptyPolList)
	if emptyPolList.Total != 0 {
		t.Fatalf("rejected policies must not be persisted, got total=%d", emptyPolList.Total)
	}

	// Missing program -> 404 on policy creation/listing.
	if r := doJSON(http.MethodPost, "/api/programs/999999999/policies", map[string]any{"name": "Orphan"}); r.Code != http.StatusNotFound {
		t.Fatalf("POST policy missing program status=%d, want 404", r.Code)
	}
	if r := doRaw(http.MethodGet, "/api/programs/999999999/policies", nil); r.Code != http.StatusNotFound {
		t.Fatalf("GET policies missing program status=%d, want 404", r.Code)
	}

	// Valid Policy A1 creation (201).
	r = doJSON(http.MethodPost, fmt.Sprintf("/api/programs/%d/policies", progA.ID), map[string]any{
		"name": "Policy A1",
		"exclusions": []map[string]any{
			{"type": "url", "value": "https://example.com/admin/delete", "reason": "destructive"},
		},
		"rate_limits": []map[string]any{
			{"target": "host", "target_value": "api.example.com", "requests_per_second": 5, "max_concurrent": 3},
		},
		"window": map[string]any{
			"timezone":     "America/Sao_Paulo",
			"days_of_week": []string{"mon", "tue"},
			"daily_start":  "09:00",
			"daily_end":    "17:00",
		},
		"allowed_methods": []string{"GET", "POST"},
		"test_accounts": []map[string]any{
			{"label": "member", "identifier": "member1@example.com", "role": "standard"},
		},
		"severity_rubric": map[string]any{"critical": "RCE / SQLi"},
		"known_issues": []map[string]any{
			{"title": "Rate limit bypass on login", "disposition": "accepted_risk"},
		},
		"submission_template": map[string]any{
			"title_example": "[High] Auth bypass",
			"body_markdown": "## Summary\nPoC here.",
			"fields":        []map[string]any{{"name": "poc_steps", "required": true}},
		},
	})
	if r.Code != http.StatusCreated {
		t.Fatalf("POST policy A1 status=%d body=%s", r.Code, r.Body.String())
	}
	var polA1 db.Policy
	if err := json.Unmarshal(r.Body.Bytes(), &polA1); err != nil {
		t.Fatal(err)
	}
	polIDs = append(polIDs, polA1.ID)
	if polA1.AllowedMethods == nil || len(*polA1.AllowedMethods) != 2 || polA1.Window.Timezone != "America/Sao_Paulo" {
		t.Fatalf("unexpected polA1: %+v", polA1)
	}

	// PATCH policy: clear allowed_methods to null, then set to [].
	r = doRaw(http.MethodPatch, fmt.Sprintf("/api/policies/%d", polA1.ID), []byte(`{"allowed_methods":null}`))
	if r.Code != http.StatusOK {
		t.Fatalf("PATCH policy allowed_methods=null status=%d body=%s", r.Code, r.Body.String())
	}
	var polPatched db.Policy
	_ = json.Unmarshal(r.Body.Bytes(), &polPatched)
	if polPatched.AllowedMethods != nil {
		t.Fatalf("expected allowed_methods=nil after PATCH null, got %v", *polPatched.AllowedMethods)
	}
	r = doRaw(http.MethodPatch, fmt.Sprintf("/api/policies/%d", polA1.ID), []byte(`{"allowed_methods":[]}`))
	if r.Code != http.StatusOK {
		t.Fatalf("PATCH policy allowed_methods=[] status=%d body=%s", r.Code, r.Body.String())
	}
	_ = json.Unmarshal(r.Body.Bytes(), &polPatched)
	if polPatched.AllowedMethods == nil || len(*polPatched.AllowedMethods) != 0 {
		t.Fatalf("expected allowed_methods=[] after PATCH [], got %v", polPatched.AllowedMethods)
	}

	// Create Policy B1 under Program B.
	r = doJSON(http.MethodPost, fmt.Sprintf("/api/programs/%d/policies", progB.ID), map[string]any{"name": "Policy B1"})
	if r.Code != http.StatusCreated {
		t.Fatalf("POST policy B1 status=%d body=%s", r.Code, r.Body.String())
	}
	var polB1 db.Policy
	_ = json.Unmarshal(r.Body.Bytes(), &polB1)
	polIDs = append(polIDs, polB1.ID)

	// --- 4. Campaigns CRUD, budget validation, conflicts, usage ---
	// Campaign with empty/omitted budget -> 201 (P13 budgets are optional; all-zero = unlimited).
	r = doJSON(http.MethodPost, "/api/campaigns", map[string]any{
		"program_id": progA.ID,
		"policy_id":  polA1.ID,
		"name":       "NoCap",
		"status":     "archived",
		"budget":     map[string]any{},
	})
	if r.Code != http.StatusCreated {
		t.Fatalf("campaign with empty budget status=%d body=%s, want 201", r.Code, r.Body.String())
	}
	var campNoCap db.Campaign
	if err := json.Unmarshal(r.Body.Bytes(), &campNoCap); err != nil {
		t.Fatal(err)
	}
	campIDs = append(campIDs, campNoCap.ID)
	r = doJSON(http.MethodPost, "/api/campaigns", map[string]any{
		"program_id": progA.ID,
		"policy_id":  polA1.ID,
		"name":       "NoBudgetField",
		"status":     "archived",
	})
	if r.Code != http.StatusCreated {
		t.Fatalf("campaign without budget field status=%d body=%s, want 201", r.Code, r.Body.String())
	}
	var campNoBudget db.Campaign
	if err := json.Unmarshal(r.Body.Bytes(), &campNoBudget); err != nil {
		t.Fatal(err)
	}
	campIDs = append(campIDs, campNoBudget.ID)
	// Remove the no-budget campaigns now so the later policy/program delete
	// assertions only see Campaign A.
	for _, id := range []int64{campNoCap.ID, campNoBudget.ID} {
		if err := m.pg.DeleteCampaign(id); err != nil {
			t.Fatalf("cleanup no-budget campaign %d: %v", id, err)
		}
	}
	campIDs = campIDs[:len(campIDs)-2]
	// Campaign with max_requests -> 400.
	if r := doJSON(http.MethodPost, "/api/campaigns", map[string]any{
		"program_id": progA.ID,
		"policy_id":  polA1.ID,
		"name":       "BadReqCap",
		"budget":     map[string]any{"time_seconds": 3600, "max_requests": 100},
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("campaign with max_requests status=%d, want 400", r.Code)
	}
	// Campaign with policy from another program -> 400.
	if r := doJSON(http.MethodPost, "/api/campaigns", map[string]any{
		"program_id": progA.ID,
		"policy_id":  polB1.ID,
		"name":       "CrossPolicy",
		"budget":     map[string]any{"time_seconds": 3600},
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("campaign cross-program policy status=%d, want 400", r.Code)
	}

	// Create Campaign A (201).
	r = doJSON(http.MethodPost, "/api/campaigns", map[string]any{
		"program_id":  progA.ID,
		"policy_id":   polA1.ID,
		"name":        fmt.Sprintf("API Campaign A %d", suffix),
		"description": "Continuous hunt",
		"budget": map[string]any{
			"time_seconds": 7200,
			"max_tokens":   500000,
			"max_cost_usd": 25.0,
			"pricing": map[string]any{
				"input_usd_per_million":  3.0,
				"output_usd_per_million": 15.0,
			},
		},
		"default_task_budget": map[string]any{"time_seconds": 1800, "max_tokens": 100000},
		"default_stagnation":  map[string]any{"enabled": true, "window_seconds": 600},
	})
	if r.Code != http.StatusCreated {
		t.Fatalf("POST /api/campaigns status=%d body=%s", r.Code, r.Body.String())
	}
	var campA db.Campaign
	if err := json.Unmarshal(r.Body.Bytes(), &campA); err != nil {
		t.Fatal(err)
	}
	campIDs = append(campIDs, campA.ID)

	// GET /api/campaigns filtered by program_id & status.
	r = doRaw(http.MethodGet, fmt.Sprintf("/api/campaigns?program_id=%d&status=active", progA.ID), nil)
	if r.Code != http.StatusOK {
		t.Fatalf("GET /api/campaigns status=%d body=%s", r.Code, r.Body.String())
	}
	var campList struct {
		Campaigns []db.Campaign `json:"campaigns"`
		Total     int           `json:"total"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &campList); err != nil || campList.Total != 1 || campList.Campaigns[0].ID != campA.ID {
		t.Fatalf("unexpected campaign list: %+v (err=%v)", campList, err)
	}

	// PATCH /api/campaigns/{id} rejects program_id change (400).
	if r := doJSON(http.MethodPatch, fmt.Sprintf("/api/campaigns/%d", campA.ID), map[string]any{"program_id": progB.ID}); r.Code != http.StatusBadRequest {
		t.Fatalf("PATCH campaign program_id status=%d, want 400", r.Code)
	}

	// DELETE policy referenced by campaign -> 409; DELETE program with deps -> 409.
	if r := doRaw(http.MethodDelete, fmt.Sprintf("/api/policies/%d", polA1.ID), nil); r.Code != http.StatusConflict {
		t.Fatalf("DELETE referenced policy status=%d, want 409", r.Code)
	}
	if r := doRaw(http.MethodDelete, fmt.Sprintf("/api/programs/%d", progA.ID), nil); r.Code != http.StatusConflict {
		t.Fatalf("DELETE program with deps status=%d, want 409", r.Code)
	}

	// Seed budget consumption + live task -> test reduction 409, usage 200, delete campaign 409.
	if _, err := m.pg.Exec(`
UPDATE campaign_budget_state
SET clock_started_at = now() - interval '60 seconds',
    tokens_consumed = 200000,
    tokens_reserved = 50000,
    cost_consumed = 8.0,
    cost_reserved = 2.0
WHERE campaign_id = $1`, campA.ID); err != nil {
		t.Fatalf("seed budget state: %v", err)
	}
	if r := doJSON(http.MethodPatch, fmt.Sprintf("/api/campaigns/%d", campA.ID), map[string]any{
		"budget": map[string]any{
			"time_seconds": 7200,
			"max_tokens":   249999,
			"max_cost_usd": 25.0,
			"pricing":      map[string]any{"input_usd_per_million": 3.0},
		},
	}); r.Code != http.StatusConflict {
		t.Fatalf("reduce campaign budget below consumed+reserved: status=%d body=%s, want 409", r.Code, r.Body.String())
	}

	var expID, taskID int64
	if err := m.pg.QueryRow(`INSERT INTO explorations(description, goal) VALUES ('api-usage', 'hunt') RETURNING id`).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.QueryRow(`
INSERT INTO tasks(name, description, goal, exploration_id, status, engagement_mode, campaign_id, first_run_at)
VALUES ('API Bounty Task', 'desc', 'goal', $1, 'running', 'bounty', $2, now() - interval '30 seconds')
RETURNING id`, expID, campA.ID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	taskIDs = append(taskIDs, taskID)
	if _, err := m.pg.Exec(`
INSERT INTO task_campaign_state(
    task_id, program_id, campaign_id, policy_id,
    policy_snapshot, effective_budget, effective_stagnation,
    tokens_consumed, tokens_reserved, cost_consumed, cost_reserved
) VALUES (
    $1, $2, $3, $4,
    '{}'::jsonb, '{"time_seconds":1800,"max_tokens":100000}'::jsonb,
    '{"enabled":true,"window_seconds":600}'::jsonb,
    40000, 10000, 1.5, 0.5
)`, taskID, progA.ID, campA.ID, polA1.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`INSERT INTO tool_usage(tool_key, agent_key, task_id, exploration_id) VALUES ('Bash', 'worker', $1, $2)`, taskID, expID); err != nil {
		t.Fatal(err)
	}

	// GET /api/campaigns/{id}/usage -> 200.
	r = doRaw(http.MethodGet, fmt.Sprintf("/api/campaigns/%d/usage", campA.ID), nil)
	if r.Code != http.StatusOK {
		t.Fatalf("GET /api/campaigns/%d/usage status=%d body=%s", campA.ID, r.Code, r.Body.String())
	}
	var usage db.CampaignUsage
	if err := json.Unmarshal(r.Body.Bytes(), &usage); err != nil {
		t.Fatalf("decode usage: %v", err)
	}
	if usage.TokensConsumed != 200000 || usage.TokensReserved != 50000 || usage.TokensRemaining == nil || *usage.TokensRemaining != 250000 {
		t.Fatalf("unexpected usage tokens: %+v", usage)
	}
	if usage.CostRemaining == nil || *usage.CostRemaining != 15.0 {
		t.Fatalf("unexpected usage cost remaining: %+v", usage)
	}
	if usage.ObservedRequestsApprox != 1 || len(usage.Tasks) != 1 || usage.Tasks[0].TaskID != taskID {
		t.Fatalf("unexpected usage tasks/soft metric: %+v", usage)
	}

	// GET /api/campaigns/999999999/usage -> 404.
	if r := doRaw(http.MethodGet, "/api/campaigns/999999999/usage", nil); r.Code != http.StatusNotFound {
		t.Fatalf("missing campaign usage status=%d, want 404", r.Code)
	}

	// DELETE /api/campaigns/{id} with live task -> 409.
	if r := doRaw(http.MethodDelete, fmt.Sprintf("/api/campaigns/%d", campA.ID), nil); r.Code != http.StatusConflict {
		t.Fatalf("DELETE campaign with live task status=%d body=%s, want 409", r.Code, r.Body.String())
	}

	// Soft-delete task -> DELETE campaign -> DELETE policy -> DELETE program -> DELETE company all succeed!
	if _, err := m.pg.Exec(`UPDATE tasks SET deleted_at = now() WHERE id = $1`, taskID); err != nil {
		t.Fatal(err)
	}
	for _, delPath := range []string{
		fmt.Sprintf("/api/campaigns/%d", campA.ID),
		fmt.Sprintf("/api/policies/%d", polA1.ID),
		fmt.Sprintf("/api/programs/%d", progA.ID),
	} {
		r := doRaw(http.MethodDelete, delPath, nil)
		if r.Code != http.StatusOK {
			t.Fatalf("DELETE %s status=%d body=%s", delPath, r.Code, r.Body.String())
		}
		var okResp map[string]bool
		if err := json.Unmarshal(r.Body.Bytes(), &okResp); err != nil || !okResp["ok"] {
			t.Fatalf("DELETE %s expected {\"ok\":true}, got %s", delPath, r.Body.String())
		}
	}
	if r := doRaw(http.MethodDelete, fmt.Sprintf("/api/companies/%d", companyA), []byte(`{}`)); r.Code != http.StatusOK {
		t.Fatalf("DELETE company after program deleted status=%d body=%s", r.Code, r.Body.String())
	}
}
