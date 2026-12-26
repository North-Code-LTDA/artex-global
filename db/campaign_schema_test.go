package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// TestCampaignSchemaLegacyMigrationAndIdempotency verifies CA-01:
// applying schema.sql twice against a pre-T1 legacy database with existing
// tasks, agent_prompts, and settings is idempotent, leaves pre-existing rows
// untouched, exposes legacy tasks as engagement_mode='pentest' / campaign_id=NULL,
// backfills agent_prompt_current for pentest, and enforces the new defaults and
// constraints. All DDL runs inside a rolled-back transaction so the shared test
// database is never mutated.
func TestCampaignSchemaLegacyMigrationAndIdempotency(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	tx, err := d.Begin()
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck // transactional DDL rollback leaves shared DB untouched

	execExpectFail := func(name, query string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(`SAVEPOINT sp_t1_expect_fail`); err != nil {
			t.Fatalf("%s: savepoint: %v", name, err)
		}
		_, execErr := tx.Exec(query, args...)
		if _, rbErr := tx.Exec(`ROLLBACK TO SAVEPOINT sp_t1_expect_fail`); rbErr != nil {
			t.Fatalf("%s: rollback savepoint: %v", name, rbErr)
		}
		if _, relErr := tx.Exec(`RELEASE SAVEPOINT sp_t1_expect_fail`); relErr != nil {
			t.Fatalf("%s: release savepoint: %v", name, relErr)
		}
		if execErr == nil {
			t.Fatalf("%s: expected constraint error, got nil", name)
		}
	}

	// 1. Roll the schema back to its pre-T1 legacy state inside this transaction.
	rollbackLegacyDDL := `
DROP TABLE IF EXISTS recon_import_items;
DROP TABLE IF EXISTS recon_targets;
DROP TABLE IF EXISTS recon_imports;
DROP TABLE IF EXISTS hunter_intent_state;
DROP TABLE IF EXISTS finding_verifications;
DROP TABLE IF EXISTS finding_evidence_bundles;
DROP TABLE IF EXISTS finding_attachments;
DROP TABLE IF EXISTS submission_audit;
ALTER TABLE findings DROP COLUMN IF EXISTS report_final;
ALTER TABLE findings DROP COLUMN IF EXISTS verified_at;
ALTER TABLE findings DROP COLUMN IF EXISTS verification_status;
DROP TABLE IF EXISTS redteam_techniques;
DROP TABLE IF EXISTS redteam_graph_nodes;
DROP TABLE IF EXISTS redteam_cleanup_items;
DROP TABLE IF EXISTS redteam_plans;
DROP TABLE IF EXISTS eval_runs;
DROP TABLE IF EXISTS api_token_audit;
DROP TABLE IF EXISTS api_tokens;
DROP TABLE IF EXISTS submissions;
DROP TABLE IF EXISTS program_memory;
ALTER TABLE findings DROP COLUMN IF EXISTS possible_duplicate_of_id;
ALTER TABLE findings DROP COLUMN IF EXISTS fp_class;
ALTER TABLE findings DROP COLUMN IF EXISTS fp_asset;
ALTER TABLE findings DROP COLUMN IF EXISTS fp_endpoint;
ALTER TABLE findings DROP COLUMN IF EXISTS fp_param;
ALTER TABLE findings DROP COLUMN IF EXISTS fp_root_cause;
ALTER TABLE findings DROP COLUMN IF EXISTS fp_strength;
ALTER TABLE findings DROP COLUMN IF EXISTS known_issue;
ALTER TABLE findings DROP COLUMN IF EXISTS campaign_id;
ALTER TABLE findings DROP COLUMN IF EXISTS program_id;
ALTER TABLE findings DROP COLUMN IF EXISTS duplicate_of_id;
ALTER TABLE findings DROP COLUMN IF EXISTS fingerprint;
DELETE FROM agent_prompts WHERE engagement_mode <> 'pentest';
DROP TABLE IF EXISTS task_campaign_stops;
DROP TABLE IF EXISTS task_campaign_state;
DROP TABLE IF EXISTS llm_budget_reservations;
DROP TABLE IF EXISTS campaign_budget_state;
DROP TABLE IF EXISTS agent_prompt_current;
ALTER TABLE tasks DROP CONSTRAINT IF EXISTS fk_tasks_campaign;
ALTER TABLE tasks DROP CONSTRAINT IF EXISTS tasks_engagement_mode_check;
ALTER TABLE tasks DROP COLUMN IF EXISTS campaign_id;
ALTER TABLE tasks DROP COLUMN IF EXISTS engagement_mode;
DROP TABLE IF EXISTS campaigns;
DROP TABLE IF EXISTS policies;
DROP TABLE IF EXISTS programs;
DROP INDEX IF EXISTS uq_agent_prompts_mode_version;
ALTER TABLE agent_prompts DROP CONSTRAINT IF EXISTS agent_prompts_engagement_mode_check;
ALTER TABLE agent_prompts DROP COLUMN IF EXISTS engagement_mode;
ALTER TABLE agent_prompts DROP CONSTRAINT IF EXISTS agent_prompts_agent_id_version_key;
ALTER TABLE agent_prompts ADD CONSTRAINT agent_prompts_agent_id_version_key UNIQUE (agent_id, version);
`
	if _, err := tx.Exec(rollbackLegacyDDL); err != nil {
		t.Fatalf("simulate pre-T1 legacy schema: %v", err)
	}

	// 2. Seed pre-existing legacy task, prompt, and settings rows before T1 DDL runs.
	suffix := time.Now().UnixNano()
	var legacyExpID, legacyTaskID int64
	if err := tx.QueryRow(`INSERT INTO explorations(description, goal) VALUES ('legacy-desc', 'legacy-goal') RETURNING id`).
		Scan(&legacyExpID); err != nil {
		t.Fatalf("insert legacy exploration: %v", err)
	}
	if err := tx.QueryRow(`INSERT INTO tasks(name, description, goal, exploration_id) VALUES ('legacy-name', 'legacy-desc', 'legacy-goal', $1) RETURNING id`, legacyExpID).
		Scan(&legacyTaskID); err != nil {
		t.Fatalf("insert legacy task: %v", err)
	}

	legacyAgentKey := fmt.Sprintf("legacy_t1_%d", suffix)
	var legacyAgentID, legacyPromptID int64
	if err := tx.QueryRow(`INSERT INTO agents(key, name, role, builtin, enabled) VALUES ($1, 'Legacy T1 Agent', 'assistant', false, true) RETURNING id`, legacyAgentKey).
		Scan(&legacyAgentID); err != nil {
		t.Fatalf("insert legacy agent: %v", err)
	}
	if err := tx.QueryRow(`INSERT INTO agent_prompts(agent_id, version, template_text, note, updated_by) VALUES ($1, 1, 'legacy prompt template v1', 'legacy note', 'legacy-user') RETURNING id`, legacyAgentID).
		Scan(&legacyPromptID); err != nil {
		t.Fatalf("insert legacy prompt: %v", err)
	}
	if _, err := tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, legacyPromptID, legacyAgentID); err != nil {
		t.Fatalf("set legacy current_prompt_id: %v", err)
	}

	legacySettingKey := fmt.Sprintf("legacy_t1_setting_%d", suffix)
	if _, err := tx.Exec(`INSERT INTO settings(key, value) VALUES ($1, 'legacy-setting-value')`, legacySettingKey); err != nil {
		t.Fatalf("insert legacy setting: %v", err)
	}

	// 3. Apply schema.sql twice and verify idempotency (a).
	if _, err := tx.Exec(schemaSQL); err != nil {
		t.Fatalf("apply schemaSQL (1st run on legacy DB): %v", err)
	}
	if _, err := tx.Exec(schemaSQL); err != nil {
		t.Fatalf("apply schemaSQL (2nd run idempotency): %v", err)
	}

	for _, table := range []string{
		"programs",
		"policies",
		"campaigns",
		"campaign_budget_state",
		"llm_budget_reservations",
		"task_campaign_state",
		"task_campaign_stops",
		"agent_prompt_current",
		"hunter_intent_state",
		"recon_imports",
		"recon_targets",
		"recon_import_items",
		"api_tokens",
		"api_token_audit",
		"eval_runs",
		"redteam_plans",
		"redteam_techniques",
		"redteam_graph_nodes",
		"redteam_cleanup_items",
	} {
		var reg sql.NullString
		if err := tx.QueryRow(`SELECT to_regclass($1)::text`, table).Scan(&reg); err != nil {
			t.Fatalf("inspect table %s: %v", table, err)
		}
		if !reg.Valid {
			t.Fatalf("expected table %s to exist after migration", table)
		}
	}

	var oldPromptConstraint int
	if err := tx.QueryRow(`SELECT count(*) FROM pg_constraint WHERE conrelid='agent_prompts'::regclass AND conname='agent_prompts_agent_id_version_key'`).
		Scan(&oldPromptConstraint); err != nil {
		t.Fatalf("check old agent_prompts constraint: %v", err)
	}
	if oldPromptConstraint != 0 {
		t.Fatalf("legacy constraint agent_prompts_agent_id_version_key still present")
	}

	// 4. Verify legacy task reads engagement_mode='pentest' and campaign_id=NULL (b),
	// and all pre-existing fields remain untouched (c).
	gotTask, err := scanTask(tx.QueryRow(`SELECT `+taskCols+` FROM tasks WHERE id=$1`, legacyTaskID))
	if err != nil {
		t.Fatalf("scan legacy task after migration: %v", err)
	}
	if gotTask.EngagementMode != EngagementModePentest {
		t.Fatalf("legacy task engagement_mode=%q, want %q", gotTask.EngagementMode, EngagementModePentest)
	}
	if gotTask.CampaignID != nil {
		t.Fatalf("legacy task campaign_id=%v, want nil", *gotTask.CampaignID)
	}
	if gotTask.Name != "legacy-name" || gotTask.Description != "legacy-desc" || gotTask.Goal != "legacy-goal" || gotTask.Status != "created" {
		t.Fatalf("legacy task content mutated: %+v", gotTask)
	}

	// Verify legacy prompt, agents.current_prompt_id, agent_prompt_current backfill, and settings (c).
	var promptMode, promptText, promptNote, promptBy string
	var promptVersion int
	if err := tx.QueryRow(`SELECT version, engagement_mode, template_text, COALESCE(note,''), COALESCE(updated_by,'') FROM agent_prompts WHERE id=$1`, legacyPromptID).
		Scan(&promptVersion, &promptMode, &promptText, &promptNote, &promptBy); err != nil {
		t.Fatalf("read legacy prompt after migration: %v", err)
	}
	if promptVersion != 1 || promptMode != EngagementModePentest || promptText != "legacy prompt template v1" || promptNote != "legacy note" || promptBy != "legacy-user" {
		t.Fatalf("legacy prompt mutated: ver=%d mode=%q text=%q note=%q by=%q", promptVersion, promptMode, promptText, promptNote, promptBy)
	}

	var curPromptID, backfilledPromptID int64
	if err := tx.QueryRow(`SELECT current_prompt_id FROM agents WHERE id=$1`, legacyAgentID).Scan(&curPromptID); err != nil {
		t.Fatalf("read agents.current_prompt_id: %v", err)
	}
	if curPromptID != legacyPromptID {
		t.Fatalf("agents.current_prompt_id=%d, want %d", curPromptID, legacyPromptID)
	}
	if err := tx.QueryRow(`SELECT current_prompt_id FROM agent_prompt_current WHERE agent_id=$1 AND engagement_mode='pentest'`, legacyAgentID).
		Scan(&backfilledPromptID); err != nil {
		t.Fatalf("read backfilled agent_prompt_current: %v", err)
	}
	if backfilledPromptID != legacyPromptID {
		t.Fatalf("agent_prompt_current.current_prompt_id=%d, want %d", backfilledPromptID, legacyPromptID)
	}

	var settingVal string
	if err := tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, legacySettingKey).Scan(&settingVal); err != nil {
		t.Fatalf("read legacy setting: %v", err)
	}
	if settingVal != "legacy-setting-value" {
		t.Fatalf("legacy setting mutated: got %q, want %q", settingVal, "legacy-setting-value")
	}

	// 5. Verify new defaults and basic constraints (d).
	// 5a. Mode-scoped prompt uniqueness: same (agent_id, version=1) allowed in 'bounty', duplicate rejected, invalid mode rejected.
	if _, err := tx.Exec(`INSERT INTO agent_prompts(agent_id, engagement_mode, version, template_text) VALUES ($1, 'bounty', 1, 'bounty prompt v1')`, legacyAgentID); err != nil {
		t.Fatalf("insert bounty version 1 prompt failed (old unique constraint not replaced?): %v", err)
	}
	execExpectFail("duplicate agent_prompts (agent_id, engagement_mode, version)",
		`INSERT INTO agent_prompts(agent_id, engagement_mode, version, template_text) VALUES ($1, 'bounty', 1, 'dup')`, legacyAgentID)
	execExpectFail("invalid agent_prompts.engagement_mode",
		`INSERT INTO agent_prompts(agent_id, engagement_mode, version, template_text) VALUES ($1, 'redteam', 1, 'bad')`, legacyAgentID)

	// 5b. Programs require an existing company (ON DELETE RESTRICT) and valid name/status.
	var companyA, companyB int64
	if err := tx.QueryRow(`INSERT INTO companies(name, nkey) VALUES ($1, $2) RETURNING id`,
		fmt.Sprintf("T1 Co A %d", suffix), fmt.Sprintf("t1-co-a-%d", suffix)).Scan(&companyA); err != nil {
		t.Fatalf("insert companyA: %v", err)
	}
	if err := tx.QueryRow(`INSERT INTO companies(name, nkey) VALUES ($1, $2) RETURNING id`,
		fmt.Sprintf("T1 Co B %d", suffix), fmt.Sprintf("t1-co-b-%d", suffix)).Scan(&companyB); err != nil {
		t.Fatalf("insert companyB: %v", err)
	}
	execExpectFail("program with blank name",
		`INSERT INTO programs(company_id, name) VALUES ($1, '   ')`, companyA)
	execExpectFail("program with invalid status",
		`INSERT INTO programs(company_id, name, status) VALUES ($1, 'Bad Status', 'paused')`, companyA)
	execExpectFail("program with missing company FK",
		`INSERT INTO programs(company_id, name) VALUES ($1, 'Orphan')`, int64(1<<60))

	var programA, programB int64
	var programStatus string
	if err := tx.QueryRow(`INSERT INTO programs(company_id, name) VALUES ($1, 'Program A') RETURNING id, status`, companyA).
		Scan(&programA, &programStatus); err != nil {
		t.Fatalf("insert programA: %v", err)
	}
	if programStatus != "active" {
		t.Fatalf("program default status=%q, want active", programStatus)
	}
	if err := tx.QueryRow(`INSERT INTO programs(company_id, name) VALUES ($1, 'Program B') RETURNING id`, companyB).
		Scan(&programB); err != nil {
		t.Fatalf("insert programB: %v", err)
	}
	execExpectFail("delete company referenced by program (RESTRICT)",
		`DELETE FROM companies WHERE id=$1`, companyA)

	// 5c. Policies defaults (window={"timezone":"UTC"}, allowed_methods NULL, JSONB type checks).
	var policyA, policyB int64
	var exclusionsRaw, rateLimitsRaw, windowRaw, testAccountsRaw, rubricRaw, knownIssuesRaw, subTemplateRaw []byte
	var allowedMethods sql.NullString
	if err := tx.QueryRow(`
INSERT INTO policies(program_id) VALUES ($1)
RETURNING id, exclusions, rate_limits, "window", allowed_methods::text, test_accounts, severity_rubric, known_issues, submission_template`, programA).
		Scan(&policyA, &exclusionsRaw, &rateLimitsRaw, &windowRaw, &allowedMethods, &testAccountsRaw, &rubricRaw, &knownIssuesRaw, &subTemplateRaw); err != nil {
		t.Fatalf("insert policyA with defaults: %v", err)
	}
	if allowedMethods.Valid {
		t.Fatalf("policy default allowed_methods=%q, want NULL", allowedMethods.String)
	}
	var win map[string]string
	if err := json.Unmarshal(windowRaw, &win); err != nil || win["timezone"] != "UTC" {
		t.Fatalf("policy default window=%s, want {\"timezone\":\"UTC\"}", windowRaw)
	}
	if string(exclusionsRaw) != "[]" || string(rateLimitsRaw) != "[]" || string(testAccountsRaw) != "[]" ||
		string(rubricRaw) != "{}" || string(knownIssuesRaw) != "[]" || string(subTemplateRaw) != "{}" {
		t.Fatalf("unexpected policy JSON defaults: exclusions=%s rate_limits=%s test_accounts=%s rubric=%s known_issues=%s template=%s",
			exclusionsRaw, rateLimitsRaw, testAccountsRaw, rubricRaw, knownIssuesRaw, subTemplateRaw)
	}
	execExpectFail("policy exclusions non-array",
		`INSERT INTO policies(program_id, exclusions) VALUES ($1, '{}'::jsonb)`, programA)
	execExpectFail("policy window non-object",
		`INSERT INTO policies(program_id, "window") VALUES ($1, '[]'::jsonb)`, programA)
	execExpectFail("policy allowed_methods non-array",
		`INSERT INTO policies(program_id, allowed_methods) VALUES ($1, '{}'::jsonb)`, programA)
	if err := tx.QueryRow(`INSERT INTO policies(program_id, name, allowed_methods) VALUES ($1, 'Policy B', '["GET","HEAD"]'::jsonb) RETURNING id`, programB).
		Scan(&policyB); err != nil {
		t.Fatalf("insert policyB: %v", err)
	}

	// 5d. Campaigns composite FK (policy_id, program_id) -> policies(id, program_id) and defaults.
	execExpectFail("campaign cross-program policy FK violation",
		`INSERT INTO campaigns(program_id, policy_id, name, budget) VALUES ($1, $2, 'Cross', '{"time_seconds":3600}'::jsonb)`, programA, policyB)
	execExpectFail("campaign non-object budget",
		`INSERT INTO campaigns(program_id, policy_id, name, budget) VALUES ($1, $2, 'BadBudget', '[]'::jsonb)`, programA, policyA)
	execExpectFail("campaign blank name",
		`INSERT INTO campaigns(program_id, policy_id, name, budget) VALUES ($1, $2, ' ', '{"time_seconds":3600}'::jsonb)`, programA, policyA)

	var campaignID int64
	var campStatus string
	var defaultTaskBudgetRaw, defaultStagnationRaw []byte
	if err := tx.QueryRow(`
INSERT INTO campaigns(program_id, policy_id, name, budget)
VALUES ($1, $2, 'Campaign A', '{"time_seconds":3600}'::jsonb)
RETURNING id, status, default_task_budget, default_stagnation`, programA, policyA).
		Scan(&campaignID, &campStatus, &defaultTaskBudgetRaw, &defaultStagnationRaw); err != nil {
		t.Fatalf("insert campaign: %v", err)
	}
	if campStatus != "active" {
		t.Fatalf("campaign default status=%q, want active", campStatus)
	}
	if string(defaultTaskBudgetRaw) != "{}" {
		t.Fatalf("campaign default_task_budget=%s, want {}", defaultTaskBudgetRaw)
	}
	var stag struct {
		Enabled       bool `json:"enabled"`
		WindowSeconds int  `json:"window_seconds"`
	}
	if err := json.Unmarshal(defaultStagnationRaw, &stag); err != nil || stag.Enabled || stag.WindowSeconds != 0 {
		t.Fatalf("campaign default_stagnation=%s, want {enabled:false, window_seconds:0}", defaultStagnationRaw)
	}

	// Verify set_updated_at trigger fires on campaigns UPDATE.
	if _, err := tx.Exec(`ALTER TABLE campaigns DISABLE TRIGGER trg_campaigns_upd`); err != nil {
		t.Fatalf("disable campaigns trigger for backdate: %v", err)
	}
	if _, err := tx.Exec(`UPDATE campaigns SET updated_at = now() - interval '1 hour' WHERE id=$1`, campaignID); err != nil {
		t.Fatalf("backdate updated_at: %v", err)
	}
	if _, err := tx.Exec(`ALTER TABLE campaigns ENABLE TRIGGER trg_campaigns_upd`); err != nil {
		t.Fatalf("re-enable campaigns trigger: %v", err)
	}
	var beforeUpd, afterUpd time.Time
	if err := tx.QueryRow(`SELECT updated_at FROM campaigns WHERE id=$1`, campaignID).Scan(&beforeUpd); err != nil {
		t.Fatalf("read before updated_at: %v", err)
	}
	if err := tx.QueryRow(`UPDATE campaigns SET description='updated' WHERE id=$1 RETURNING updated_at`, campaignID).Scan(&afterUpd); err != nil {
		t.Fatalf("update campaign description: %v", err)
	}
	if !afterUpd.After(beforeUpd) {
		t.Fatalf("trg_campaigns_upd did not advance updated_at: before=%v after=%v", beforeUpd, afterUpd)
	}

	// 5e. Tasks engagement_mode CHECK and campaign_id FK (ON DELETE RESTRICT).
	execExpectFail("tasks invalid engagement_mode",
		`UPDATE tasks SET engagement_mode='invalid' WHERE id=$1`, legacyTaskID)
	execExpectFail("tasks nonexistent campaign_id FK",
		`UPDATE tasks SET campaign_id=$2 WHERE id=$1`, legacyTaskID, int64(1<<60))
	if _, err := tx.Exec(`UPDATE tasks SET engagement_mode='bounty', campaign_id=$2 WHERE id=$1`, legacyTaskID, campaignID); err != nil {
		t.Fatalf("link task to campaign in bounty mode: %v", err)
	}
	execExpectFail("delete campaign referenced by task (RESTRICT)",
		`DELETE FROM campaigns WHERE id=$1`, campaignID)
	if _, err := tx.Exec(`UPDATE tasks SET engagement_mode='redteam' WHERE id=$1`, legacyTaskID); err != nil {
		t.Fatalf("set redteam engagement_mode: %v", err)
	}

	// 5f. campaign_budget_state, llm_budget_reservations, task_campaign_state, task_campaign_stops.
	if _, err := tx.Exec(`INSERT INTO campaign_budget_state(campaign_id) VALUES ($1)`, campaignID); err != nil {
		t.Fatalf("insert campaign_budget_state: %v", err)
	}
	execExpectFail("campaign_budget_state negative tokens_reserved",
		`UPDATE campaign_budget_state SET tokens_reserved=-1 WHERE campaign_id=$1`, campaignID)

	if _, err := tx.Exec(`INSERT INTO llm_budget_reservations(campaign_id, task_id, agent, reserved_tokens, reserved_cost) VALUES ($1, $2, 'planner', 1000, 0.01)`, campaignID, legacyTaskID); err != nil {
		t.Fatalf("insert llm_budget_reservations: %v", err)
	}
	execExpectFail("llm_budget_reservations invalid status",
		`INSERT INTO llm_budget_reservations(campaign_id, task_id, reserved_tokens, reserved_cost, status) VALUES ($1, $2, 10, 0, 'invalid')`, campaignID, legacyTaskID)

	execExpectFail("task_campaign_state stop_reason without stopped_at",
		`INSERT INTO task_campaign_state(task_id, program_id, campaign_id, policy_id, policy_snapshot, effective_budget, effective_stagnation, stop_reason, stopped_at)
		 VALUES ($1, $2, $3, $4, '{}'::jsonb, '{}'::jsonb, '{}'::jsonb, 'stagnated', NULL)`,
		legacyTaskID, programA, campaignID, policyA)
	execExpectFail("task_campaign_state stopped_at without stop_reason",
		`INSERT INTO task_campaign_state(task_id, program_id, campaign_id, policy_id, policy_snapshot, effective_budget, effective_stagnation, stop_reason, stopped_at)
		 VALUES ($1, $2, $3, $4, '{}'::jsonb, '{}'::jsonb, '{}'::jsonb, '', now())`,
		legacyTaskID, programA, campaignID, policyA)
	execExpectFail("task_campaign_state invalid stop_reason",
		`INSERT INTO task_campaign_state(task_id, program_id, campaign_id, policy_id, policy_snapshot, effective_budget, effective_stagnation, stop_reason, stopped_at)
		 VALUES ($1, $2, $3, $4, '{}'::jsonb, '{}'::jsonb, '{}'::jsonb, 'budget_requests_exhausted', now())`,
		legacyTaskID, programA, campaignID, policyA)

	if _, err := tx.Exec(`
INSERT INTO task_campaign_state(task_id, program_id, campaign_id, policy_id, policy_snapshot, effective_budget, effective_stagnation)
VALUES ($1, $2, $3, $4, '{}'::jsonb, '{}'::jsonb, '{"enabled":false,"window_seconds":0}'::jsonb)`,
		legacyTaskID, programA, campaignID, policyA); err != nil {
		t.Fatalf("insert valid task_campaign_state: %v", err)
	}
	if _, err := tx.Exec(`UPDATE task_campaign_state SET stop_reason='budget_tokens_exhausted', stopped_at=now() WHERE task_id=$1`, legacyTaskID); err != nil {
		t.Fatalf("update task_campaign_state stop_reason: %v", err)
	}
	if _, err := tx.Exec(`INSERT INTO task_campaign_stops(task_id, stop_reason, stopped_at) VALUES ($1, 'budget_tokens_exhausted', now())`, legacyTaskID); err != nil {
		t.Fatalf("insert task_campaign_stops: %v", err)
	}
}

// TestOpenIdempotentAndTaskEngagementRoundTrip validates that db.Open is
// idempotent across consecutive calls and that CreateTask / CreateTaskWithOptions /
// GetTask / ListTasks / UpdateTask preserve engagement_mode and campaign_id.
func TestOpenIdempotentAndTaskEngagementRoundTrip(t *testing.T) {
	dsn := testDSN(t)
	d1, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d1.Close() })

	d2, err := Open(dsn)
	if err != nil {
		t.Fatalf("second Open(dsn) failed: %v", err)
	}
	t.Cleanup(func() { _ = d2.Close() })

	// Default CreateTask keeps engagement_mode='pentest' and campaign_id=nil.
	pentestTask, err := d1.CreateTask("t1-default-pentest", "goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() { _ = d1.DeleteTask(pentestTask.ID) })
	if pentestTask.EngagementMode != EngagementModePentest || pentestTask.CampaignID != nil {
		t.Fatalf("CreateTask defaults=%q/%v, want pentest/nil", pentestTask.EngagementMode, pentestTask.CampaignID)
	}
	gotPentest, err := d1.GetTask(pentestTask.ID)
	if err != nil || gotPentest == nil {
		t.Fatalf("GetTask pentest: got=%+v err=%v", gotPentest, err)
	}
	if gotPentest.EngagementMode != EngagementModePentest || gotPentest.CampaignID != nil {
		t.Fatalf("GetTask pentest=%q/%v, want pentest/nil", gotPentest.EngagementMode, gotPentest.CampaignID)
	}

	// Create company -> program -> policy -> campaign fixture for campaign-linked tasks.
	suffix := time.Now().UnixNano()
	companyID, _, err := d1.Companies().UpsertCompany(fmt.Sprintf("T1 RoundTrip Co %d", suffix), "")
	if err != nil {
		t.Fatalf("UpsertCompany: %v", err)
	}
	var programID, policyID, campaignID int64
	if err := d1.QueryRow(`INSERT INTO programs(company_id, name) VALUES ($1, $2) RETURNING id`,
		companyID, fmt.Sprintf("T1 Program %d", suffix)).Scan(&programID); err != nil {
		t.Fatalf("insert program: %v", err)
	}
	if err := d1.QueryRow(`INSERT INTO policies(program_id, name) VALUES ($1, 'default') RETURNING id`, programID).
		Scan(&policyID); err != nil {
		t.Fatalf("insert policy: %v", err)
	}
	if err := d1.QueryRow(`INSERT INTO campaigns(program_id, policy_id, name, budget) VALUES ($1, $2, 'T1 Camp', '{"time_seconds":1800}'::jsonb) RETURNING id`,
		programID, policyID).Scan(&campaignID); err != nil {
		t.Fatalf("insert campaign: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d1.Exec(`DELETE FROM campaigns WHERE id=$1`, campaignID)
		_, _ = d1.Exec(`DELETE FROM policies WHERE id=$1`, policyID)
		_, _ = d1.Exec(`DELETE FROM programs WHERE id=$1`, programID)
		_, _ = d1.Exec(`DELETE FROM companies WHERE id=$1`, companyID)
	})

	cidArg := campaignID
	bountyTask, err := d1.CreateTaskWithOptions("t1-bounty", "continuous hunt", TaskCreateOptions{
		EngagementMode: EngagementModeBounty,
		CampaignID:     &cidArg,
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions bounty: %v", err)
	}
	cidArg = 0 // mutate caller pointer to ensure Task owns its copy
	t.Cleanup(func() { _ = d1.DeleteTask(bountyTask.ID) })

	if bountyTask.EngagementMode != EngagementModeBounty || bountyTask.CampaignID == nil || *bountyTask.CampaignID != campaignID {
		t.Fatalf("bountyTask=%q/%v, want bounty/%d", bountyTask.EngagementMode, bountyTask.CampaignID, campaignID)
	}
	gotBounty, err := d1.GetTask(bountyTask.ID)
	if err != nil || gotBounty == nil {
		t.Fatalf("GetTask bounty: got=%+v err=%v", gotBounty, err)
	}
	if gotBounty.EngagementMode != EngagementModeBounty || gotBounty.CampaignID == nil || *gotBounty.CampaignID != campaignID {
		t.Fatalf("GetTask bounty=%q/%v, want bounty/%d", gotBounty.EngagementMode, gotBounty.CampaignID, campaignID)
	}

	newName := "t1-bounty-renamed"
	updatedBounty, err := d1.UpdateTask(bountyTask.ID, TaskPatch{Name: &newName})
	if err != nil || updatedBounty == nil {
		t.Fatalf("UpdateTask bounty: got=%+v err=%v", updatedBounty, err)
	}
	if updatedBounty.EngagementMode != EngagementModeBounty || updatedBounty.CampaignID == nil || *updatedBounty.CampaignID != campaignID {
		t.Fatalf("UpdateTask bounty lost campaign fields: %+v", updatedBounty)
	}

	list, err := d1.ListTasks()
	if err != nil {
		t.Fatalf("ListTasks: %v", err)
	}
	foundBounty := false
	for _, item := range list {
		if item.ID == bountyTask.ID {
			foundBounty = true
			if item.EngagementMode != EngagementModeBounty || item.CampaignID == nil || *item.CampaignID != campaignID {
				t.Fatalf("ListTasks bounty item=%+v", item)
			}
		}
	}
	if !foundBounty {
		t.Fatalf("bounty task %d missing from ListTasks", bountyTask.ID)
	}

	// Invalid engagement_mode or unknown campaign_id must fail and roll back cleanly.
	badDesc := fmt.Sprintf("t1-invalid-mode-%d", suffix)
	if _, err := d1.CreateTaskWithOptions(badDesc, "goal", TaskCreateOptions{EngagementMode: "invalid"}); err == nil {
		t.Fatalf("expected error for invalid engagement_mode")
	}
	missingCampaign := int64(1 << 60)
	if _, err := d1.CreateTaskWithOptions(badDesc, "goal", TaskCreateOptions{CampaignID: &missingCampaign}); err == nil {
		t.Fatalf("expected error for nonexistent campaign_id")
	}
	var leaked int
	if err := d1.QueryRow(`SELECT count(*) FROM explorations WHERE description=$1`, badDesc).Scan(&leaked); err != nil {
		t.Fatalf("check rollback: %v", err)
	}
	if leaked != 0 {
		t.Fatalf("failed CreateTaskWithOptions leaked %d exploration rows", leaked)
	}
}
