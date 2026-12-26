package server

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestServerCampaignContextProviderDBSnapshotCompanyAndIsolation(t *testing.T) {
	m, err := NewManager(testTempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	t.Setenv(notifyBackgroundDisabledEnv, "1")

	suffix := time.Now().UnixNano()
	coID, _, err := m.pg.Companies().UpsertCompany(fmt.Sprintf("T7 Scope Co %d", suffix), "")
	if err != nil {
		t.Fatalf("UpsertCompany: %v", err)
	}
	defer func() {
		_, _ = m.pg.Companies().DeleteCompanyWithAssets(coID, true)
	}()

	// Seed company scope rules (positive scope lives ONLY on Company).
	domainName := fmt.Sprintf("t7ctx-%d.com", suffix)
	m.pg.Companies().AddScope(coID, []string{domainName, "203.0.113.0/24"}, "t7 test scope")

	// Seed company assets including an HTTP service with Auth credentials —
	// credentials on assets must NEVER leak into campaign context.
	rootID, err := m.pg.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: domainName})
	if err != nil {
		t.Fatalf("UpsertRootDomain: %v", err)
	}
	svcURL := "https://api." + domainName
	svcID, err := m.pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: svcURL,
		Auth: []map[string]any{
			{"type": "basic", "username": "admin", "password": "ASSET_AUTH_PASSWORD_LEAK_GUARD", "token": "ASSET_AUTH_TOKEN_LEAK_GUARD"},
		},
	})
	if err != nil {
		t.Fatalf("UpsertHTTPService: %v", err)
	}
	defer func() {
		_, _ = m.pg.Assets().DeleteByIDs([]int64{svcID, rootID})
	}()

	prog, err := m.pg.CreateProgram(db.ProgramCreateInput{
		CompanyID:   coID,
		Name:        fmt.Sprintf("T7 Program %d", suffix),
		Description: "Program inheriting company scope",
	})
	if err != nil {
		t.Fatalf("CreateProgram: %v", err)
	}
	defer func() { _ = m.pg.DeleteProgram(prog.ID) }()

	methods := []string{"GET", "POST"}
	rps := 4.0
	pol, err := m.pg.CreatePolicy(prog.ID, db.PolicyInput{
		Name: "T7 Snapshot Policy",
		Exclusions: []db.PolicyExclusion{
			{Type: "subdomain", Value: "oos." + domainName, Reason: "snapshot-only exclusion"},
		},
		AllowedMethods: &methods,
		Window: &db.PolicyWindow{
			Timezone:   "UTC",
			DaysOfWeek: []string{"mon", "wed", "fri"},
			DailyStart: "09:00",
			DailyEnd:   "18:00",
		},
		RateLimits: []db.RateLimitRule{
			{Target: "global", RequestsPerSecond: &rps, Note: "be gentle"},
		},
		KnownIssues: []db.KnownIssue{
			{Title: "Known clickjacking on static landing", Disposition: "accepted_risk"},
		},
		SeverityRubric: db.SeverityRubric{
			Critical: "RCE or full tenant compromise",
			High:     "Cross-account IDOR",
		},
		TestAccounts: []db.TestAccount{
			{Label: "qa-user", Identifier: "qa@t7.example.com", Role: "user", Notes: "sandbox"},
		},
		SubmissionTemplate: db.SubmissionTemplate{
			TitleExample: "DO_NOT_LEAK_SUBMISSION_TITLE",
			BodyMarkdown: "DO_NOT_LEAK_SUBMISSION_BODY",
		},
	})
	if err != nil {
		t.Fatalf("CreatePolicy: %v", err)
	}
	defer func() { _ = m.pg.DeletePolicy(pol.ID) }()

	camp, err := m.pg.CreateCampaign(db.CampaignCreateInput{
		ProgramID: prog.ID,
		PolicyID:  pol.ID,
		Name:      fmt.Sprintf("T7 Campaign %d", suffix),
		Budget: db.Budget{
			TimeSeconds: 7200,
			MaxTokens:   200000,
			MaxCostUSD:  20.0,
			Pricing:     db.BudgetPricing{InputUSDPerMillion: 2.0, OutputUSDPerMillion: 8.0},
		},
		DefaultTaskBudget: &db.TaskBudget{
			TimeSeconds: 1800,
			MaxTokens:   50000,
			MaxCostUSD:  5.0,
		},
		DefaultStagnation: &db.Stagnation{
			Enabled:       true,
			WindowSeconds: 600,
		},
	})
	if err != nil {
		t.Fatalf("CreateCampaign: %v", err)
	}
	defer func() { _ = m.pg.DeleteCampaign(camp.ID) }()

	// Create bounty, pentest (linked to campaign), and redteam (linked to campaign) tasks.
	bountyTask, err := m.CreateTaskWithOptions("bounty ctx", "find high value bugs", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeBounty,
		CampaignID:     &camp.ID,
	})
	if err != nil {
		t.Fatalf("CreateTask bounty: %v", err)
	}
	pentestTask, err := m.CreateTaskWithOptions("pentest ctx", "pentest linked to campaign", db.TaskCreateOptions{
		EngagementMode: db.EngagementModePentest,
		CampaignID:     &camp.ID,
	})
	if err != nil {
		t.Fatalf("CreateTask pentest: %v", err)
	}
	redteamTask, err := m.CreateTaskWithOptions("redteam ctx", "redteam linked to campaign", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeRedteam,
		CampaignID:     &camp.ID,
	})
	if err != nil {
		t.Fatalf("CreateTask redteam: %v", err)
	}
	defer func() {
		_, _ = m.DeleteTask(bountyTask.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(pentestTask.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(redteamTask.ID, DeleteTaskOptions{})
	}()

	bountyID, _ := parseTaskID(bountyTask.ID)
	pentestID, _ := parseTaskID(pentestTask.ID)
	redteamID, _ := parseTaskID(redteamTask.ID)

	// Mutate live policy AFTER bounty task creation to prove the context reads
	// the frozen policy_snapshot from task_campaign_state.
	mutatedExcl := []db.PolicyExclusion{
		{Type: "subdomain", Value: "live-mutated." + domainName, Reason: "after task creation"},
	}
	if _, err := m.pg.UpdatePolicy(pol.ID, db.PolicyPatch{Exclusions: &mutatedExcl}); err != nil {
		t.Fatalf("UpdatePolicy: %v", err)
	}

	// Simulate live budget usage + progress timestamps in campaign_budget_state / task_campaign_state.
	fixedClock := time.Date(2026, 12, 24, 14, 0, 0, 0, time.UTC)
	fixedProgress := time.Date(2026, 12, 24, 14, 5, 0, 0, time.UTC)
	if _, err := m.pg.Exec(`
UPDATE campaign_budget_state
   SET clock_started_at = $2, tokens_consumed = 15000, tokens_reserved = 2500,
       cost_consumed = 1.5, cost_reserved = 0.25
 WHERE campaign_id = $1`, camp.ID, fixedClock); err != nil {
		t.Fatalf("update campaign_budget_state: %v", err)
	}
	if _, err := m.pg.Exec(`
UPDATE task_campaign_state
   SET tokens_consumed = 7000, tokens_reserved = 1000,
       cost_consumed = 0.7, cost_reserved = 0.1,
       last_progress_at = $2
 WHERE task_id = $1`, bountyID, fixedProgress); err != nil {
		t.Fatalf("update task_campaign_state: %v", err)
	}

	// 1. Pentest and Redteam NEVER get campaign context even when linked to a campaign.
	if got := buildPlannerCampaignContextForTask(m.pg, pentestID); got != "" {
		t.Fatalf("pentest task linked to campaign must get empty planner context, got:\n%s", got)
	}
	if got := buildWorkerCampaignContextForTask(m.pg, pentestID); got != "" {
		t.Fatalf("pentest task linked to campaign must get empty worker context, got:\n%s", got)
	}
	if got := buildPlannerCampaignContextForTask(m.pg, redteamID); got != "" {
		t.Fatalf("redteam task linked to campaign must get empty planner context, got:\n%s", got)
	}
	if got := buildWorkerCampaignContextForTask(m.pg, redteamID); got != "" {
		t.Fatalf("redteam task linked to campaign must get empty worker context, got:\n%s", got)
	}

	// 2. Bounty task gets full deterministic planner & worker context blocks.
	plannerOut := buildPlannerCampaignContextForTask(m.pg, bountyID)
	workerOut := buildWorkerCampaignContextForTask(m.pg, bountyID)

	if plannerOut == "" || workerOut == "" {
		t.Fatalf("expected non-empty bounty campaign context: planner=%q worker=%q", plannerOut, workerOut)
	}
	if len(plannerOut) > agent.CampaignPlannerContextMaxBytes || len(workerOut) > agent.CampaignWorkerContextMaxBytes {
		t.Fatalf("byte budget exceeded: planner=%d worker=%d", len(plannerOut), len(workerOut))
	}
	if !utf8.ValidString(plannerOut) || !utf8.ValidString(workerOut) {
		t.Fatal("invalid UTF-8 in server-built campaign context")
	}

	// Verify snapshot isolation (old exclusion present, live-mutated exclusion absent).
	for name, out := range map[string]string{"planner": plannerOut, "worker": workerOut} {
		if !strings.Contains(out, "oos."+domainName) {
			t.Fatalf("%s missing frozen snapshot exclusion:\n%s", name, out)
		}
		if strings.Contains(out, "live-mutated."+domainName) {
			t.Fatalf("%s leaked live-mutated policy instead of frozen snapshot:\n%s", name, out)
		}
		// Read-only company scope + company assets included.
		for _, want := range []string{
			domainName,
			"203.0.113.0/24",
			svcURL,
			"metodos_permitidos: GET, POST",
			"global: 4 rps",
			"[accepted_risk] Known clickjacking on static landing",
			"qa-user | id=qa@t7.example.com | role=user | notes=sandbox",
			"RCE or full tenant compromise",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("%s missing %q:\n%s", name, want, out)
			}
		}
		// Never leak submission template or asset auth credentials.
		for _, forbidden := range []string{
			"DO_NOT_LEAK_SUBMISSION_TITLE",
			"DO_NOT_LEAK_SUBMISSION_BODY",
			"ASSET_AUTH_PASSWORD_LEAK_GUARD",
			"ASSET_AUTH_TOKEN_LEAK_GUARD",
		} {
			if strings.Contains(out, forbidden) {
				t.Fatalf("%s leaked forbidden secret/template %q:\n%s", name, forbidden, out)
			}
		}
	}

	// Verify live budget consumed/reserved/remaining & stagnation in planner block.
	for _, want := range []string{
		"[CAMPANHA]",
		"cons:15000/res:2500/lim:200000(rest:182500)",
		"custo=$1.5/res:$0.25/lim:$20(rest:$18.25)",
		"cons:7000/res:1000/lim:50000(rest:42000)",
		"custo=$0.7/res:$0.1/lim:$5(rest:$4.2)",
		"estagnacao: enabled=true window=600s last_progress=2026-12-24T14:05:00Z",
	} {
		if !strings.Contains(plannerOut, want) {
			t.Fatalf("planner context missing live budget/stagnation %q:\n%s", want, plannerOut)
		}
	}

	// 3. Determinism: load data once and build repeatedly -> identical output.
	loaded, err := loadTaskCampaignContextData(m.pg, bountyID)
	if err != nil || loaded == nil {
		t.Fatalf("loadTaskCampaignContextData: data=%v err=%v", loaded, err)
	}
	if a, b := agent.BuildPlannerCampaignContext(*loaded), agent.BuildPlannerCampaignContext(*loaded); a != b {
		t.Fatal("planner context from DB data is not deterministic")
	}
	if a, b := agent.BuildWorkerCampaignContext(*loaded), agent.BuildWorkerCampaignContext(*loaded); a != b {
		t.Fatal("worker context from DB data is not deterministic")
	}

	// 4. End-to-end agentsForTask wiring: planner gets context in user input (not
	//    system) and worker gets context in system prompt BEFORE the intent block
	//    for bounty; pentest and redteam get neither.
	prevResolve := agent.ToolResolve
	prevAugment := agent.ToolAugment
	prevPromptOverride := agent.PromptOverride
	prevPromptModeOverride := agent.PromptModeOverride
	t.Cleanup(func() {
		agent.ToolResolve = prevResolve
		agent.ToolAugment = prevAugment
		agent.PromptOverride = prevPromptOverride
		agent.PromptModeOverride = prevPromptModeOverride
	})

	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	captureProv := &scriptedProvider{}
	s := New(srvCtx, m, testTempDir(t), testTempDir(t), testTempDir(t))
	// Stop loops started by restoreTaskRuntimes while LLM is still unconfigured
	// so only our synchronous Plan/Execute calls below hit captureProv.
	s.engine.StopTask(bountyTask.ID)
	s.engine.StopTask(pentestTask.ID)
	s.engine.StopTask(redteamTask.ID)
	agent.ToolAugment = nil
	agent.ToolResolve = nil
	s.cfgMu.Lock()
	s.llmOn = true
	s.llmProv = captureProv
	s.llmCfg = agent.Config{Stream: false}
	s.cfgMu.Unlock()
	s.invalidateTaskAgents()

	// T8's hard-budget guard now reserves against the real task/campaign limits.
	// The context assertions above intentionally used small illustrative caps; raise
	// both budgets to unlimited before exercising real planner/worker LLM calls so
	// this test remains focused on context wiring, not budget exhaustion.
	if _, err := m.pg.Exec(`UPDATE campaigns SET budget = jsonb_set(jsonb_set(budget, '{max_tokens}', '0'), '{max_cost_usd}', '0') WHERE id=$1`, camp.ID); err != nil {
		t.Fatalf("raise campaign budget for planner call: %v", err)
	}
	if _, err := m.pg.Exec(`UPDATE task_campaign_state SET effective_budget = jsonb_set(jsonb_set(effective_budget, '{max_tokens}', '0'), '{max_cost_usd}', '0') WHERE task_id=$1`, bountyTask.ID); err != nil {
		t.Fatalf("raise task budget for planner call: %v", err)
	}

	bountyBundle := s.agentsForTask(bountyTask)
	if _, _, err := bountyBundle.pl.Plan(context.Background(), bountyID, m.assets, bountyTask.Store, bountyTask.Goal, nil, nil); err != nil {
		t.Fatalf("bountyBundle.pl.Plan: %v", err)
	}
	captureProv.mu.Lock()
	if len(captureProv.requests) == 0 {
		captureProv.mu.Unlock()
		t.Fatal("expected at least 1 planner request")
	}
	plReq := captureProv.requests[len(captureProv.requests)-1]
	captureProv.mu.Unlock()
	if strings.Contains(strings.Join(plReq.System, "\n"), "[CONTEXTO DE CAMPANHA") {
		t.Fatal("agentsForTask wired planner must not inject campaign context into system prompt")
	}
	var plUser strings.Builder
	for _, msg := range plReq.Messages {
		if msg.Role == "user" {
			plUser.WriteString(msg.Text())
		}
	}
	if !strings.Contains(plUser.String(), "[CONTEXTO DE CAMPANHA — PLANNER BUG BOUNTY]") || !strings.Contains(plUser.String(), "oos."+domainName) {
		t.Fatalf("agentsForTask wired bounty planner missing campaign context in user input:\n%s", plUser.String())
	}

	intentID, err := bountyTask.Store.AddNode(db.KindIntent, map[string]any{"summary": "verify idor on api"}, 9, "running", "planner", nil)
	if err != nil {
		t.Fatalf("AddNode intent: %v", err)
	}
	intentNode, err := bountyTask.Store.GetNode(intentID)
	if err != nil || intentNode == nil {
		t.Fatalf("GetNode intent: %v", err)
	}
	if _, _, err := bountyBundle.wk.Execute(context.Background(), "work#1", bountyID, m.assets, bountyTask.Store, intentNode, nil, nil, nil, nil); err != nil {
		t.Fatalf("bountyBundle.wk.Execute: %v", err)
	}
	captureProv.mu.Lock()
	wkReq := captureProv.requests[len(captureProv.requests)-1]
	captureProv.mu.Unlock()
	wkSys := strings.Join(wkReq.System, "\n")
	cIdx := strings.Index(wkSys, "[CONTEXTO DE CAMPANHA — POLÍTICA DO WORKER]")
	iIdx := strings.Index(wkSys, "【你领到的意图")
	if cIdx < 0 || iIdx < 0 || cIdx >= iIdx {
		t.Fatalf("agentsForTask wired bounty worker missing campaign context before intent block (cIdx=%d iIdx=%d)", cIdx, iIdx)
	}

	// Pentest & Redteam bundles linked to campaign receive NO campaign context.
	for _, tk := range []*Task{pentestTask, redteamTask} {
		tkID, _ := parseTaskID(tk.ID)
		b := s.agentsForTask(tk)
		if _, _, err := b.pl.Plan(context.Background(), tkID, m.assets, tk.Store, tk.Goal, nil, nil); err != nil {
			t.Fatalf("%s pl.Plan: %v", tk.EngagementMode, err)
		}
		captureProv.mu.Lock()
		req := captureProv.requests[len(captureProv.requests)-1]
		captureProv.mu.Unlock()
		if strings.Contains(strings.Join(req.System, "\n"), "[CONTEXTO DE CAMPANHA") {
			t.Fatalf("%s planner system leaked campaign context", tk.EngagementMode)
		}
		for _, msg := range req.Messages {
			if strings.Contains(msg.Text(), "[CONTEXTO DE CAMPANHA") {
				t.Fatalf("%s planner user input leaked campaign context", tk.EngagementMode)
			}
		}
	}
}
