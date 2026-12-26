package agent

import (
	"context"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type captureSystemPromptProvider struct {
	lastSystem []string
}

func (p *captureSystemPromptProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.lastSystem = append([]string(nil), req.System...)
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "ok"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}
}

func (p *captureSystemPromptProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func TestResolvePromptModeMapping(t *testing.T) {
	cases := map[string]string{
		"":            db.EngagementModePentest,
		"   ":         db.EngagementModePentest,
		"pentest":     db.EngagementModePentest,
		"redteam":     db.EngagementModePentest,
		"bounty":      db.EngagementModeBounty,
		"  bounty  ":  db.EngagementModeBounty,
		"unknown":     db.EngagementModePentest,
		"BOUNTY_TEST": db.EngagementModePentest,
	}
	for in, want := range cases {
		if got := ResolvePromptMode(in); got != want {
			t.Fatalf("ResolvePromptMode(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPentestPromptsUnchangedAndBaselineIdentical(t *testing.T) {
	t.Cleanup(func() {
		PromptOverride = nil
		PromptModeOverride = nil
		OutputLanguage = nil
	})

	// BuiltinPromptSeeds must remain strictly the existing pentest defaults.
	seeds := BuiltinPromptSeeds()
	if seeds["goals"] != goalsDefaultTemplate() {
		t.Fatalf("BuiltinPromptSeeds()[goals] diverged from goalsDefaultTemplate()")
	}
	if seeds["planner"] != plannerDefaultTemplate() {
		t.Fatalf("BuiltinPromptSeeds()[planner] diverged from plannerDefaultTemplate()")
	}
	if seeds["worker"] != workerDefaultTemplate() {
		t.Fatalf("BuiltinPromptSeeds()[worker] diverged from workerDefaultTemplate()")
	}
	if seeds["mainagent"] != mainAgentDefaultTemplate() || seeds["auto"] != autoDefaultTemplate() || seeds["pentest"] != pentestDefaultTemplate() {
		t.Fatalf("BuiltinPromptSeeds() non-orchestration defaults changed unexpectedly")
	}

	// Existing pentest defaults must not be polluted with bounty-only directives.
	if strings.Contains(plannerDefaultTemplate(), "NEVER call goal_met") && !strings.Contains(plannerDefaultTemplate(), "Bug Bounty") {
		t.Fatalf("plannerDefaultTemplate() was mutated with bounty directives")
	}
	if strings.Contains(goalsDefaultTemplate(), "Bug Bounty") {
		t.Fatalf("goalsDefaultTemplate() was mutated with bounty directives")
	}
	if strings.Contains(workerDefaultTemplate(), "Bug Bounty") {
		t.Fatalf("workerDefaultTemplate() was mutated with bounty directives")
	}

	// Without PromptOverride: pentest, redteam, empty, and unknown render identically to baseline.
	PromptOverride = nil
	PromptModeOverride = nil
	for _, mode := range []string{db.EngagementModePentest, "", "unknown"} {
		if got, want := goalsSystemForMode(mode, "/data", true), goalsSystem("/data", true); got != want {
			t.Fatalf("goals mode=%q != pentest baseline", mode)
		}
		if got, want := plannerSystemForMode(mode, "拿下目标", "/data", "/work"), plannerSystem("拿下目标", "/data", "/work"); got != want {
			t.Fatalf("planner mode=%q != pentest baseline", mode)
		}
		if got, want := workerSystemForMode(mode, "127.0.0.1:8080", "/ca.pem", "/data", "/run"), workerSystem("127.0.0.1:8080", "/ca.pem", "/data", "/run"); got != want {
			t.Fatalf("worker mode=%q != pentest baseline", mode)
		}
	}
	// Redteam now appends its own code-owned ATT&CK/OPSEC/cleanup addendum.
	for _, sys := range []string{
		goalsSystemForMode(db.EngagementModeRedteam, "/data", true),
		plannerSystemForMode(db.EngagementModeRedteam, "G", "/data", "/work"),
		workerSystemForMode(db.EngagementModeRedteam, "127.0.0.1:8080", "/ca.pem", "/data", "/run"),
	} {
		if !strings.Contains(sys, "RED TEAM MODE") || !strings.Contains(sys, "ATT&CK") {
			t.Fatalf("redteam mode missing Red Team addendum: %q", sys[:min(len(sys), 200)])
		}
	}

	// With legacy PromptOverride set (even if PromptModeOverride has bounty variants):
	// pentest, redteam, empty, unknown all honor PromptOverride identically to baseline.
	PromptOverride = func(key string) (string, bool) {
		switch key {
		case "goals":
			return "CUSTOM-PENTEST-GOALS {{.DataDir}}", true
		case "planner":
			return "CUSTOM-PENTEST-PLANNER {{.Goal}}", true
		case "worker":
			return "CUSTOM-PENTEST-WORKER {{.ProxyAddr}}", true
		}
		return "", false
	}
	PromptModeOverride = func(key, mode string) (string, bool) {
		if mode == db.EngagementModeBounty {
			return "CUSTOM-BOUNTY-" + key, true
		}
		return "", false
	}
	for _, mode := range []string{db.EngagementModePentest, "", "unknown"} {
		if got, want := goalsSystemForMode(mode, "/data", true), goalsSystem("/data", true); got != want {
			t.Fatalf("goals override mode=%q != pentest baseline", mode)
		}
		if got, want := plannerSystemForMode(mode, "拿下目标", "/data", "/work"), plannerSystem("拿下目标", "/data", "/work"); got != want {
			t.Fatalf("planner override mode=%q != pentest baseline", mode)
		}
		if got, want := workerSystemForMode(mode, "127.0.0.1:8080", "/ca.pem", "/data", "/run"), workerSystem("127.0.0.1:8080", "/ca.pem", "/data", "/run"); got != want {
			t.Fatalf("worker override mode=%q != pentest baseline", mode)
		}
	}
}

func TestBountyDefaultPromptsMandatoryDirectivesAndCatalogRendering(t *testing.T) {
	modeSeeds := BuiltinPromptModeSeeds()
	for _, key := range []string{"goals", "planner", "worker"} {
		byMode, ok := modeSeeds[key]
		if !ok {
			t.Fatalf("BuiltinPromptModeSeeds() missing %q", key)
		}
		tmpl := byMode[db.EngagementModeBounty]
		if strings.TrimSpace(tmpl) == "" {
			t.Fatalf("BuiltinPromptModeSeeds()[%q][bounty] is empty", key)
		}
		if _, hasRedteam := byMode[db.EngagementModeRedteam]; hasRedteam {
			t.Fatalf("BuiltinPromptModeSeeds()[%q] must not define a separate redteam entry", key)
		}
	}

	// Render each bounty default with its own catalog vars struct to verify template syntax.
	goalsOut, err := renderTmpl(modeSeeds["goals"][db.EngagementModeBounty], GoalsVars{DataDir: "/data", Now: "2026-12-24 00:00:00 UTC"})
	if err != nil {
		t.Fatalf("render goals bounty default: %v", err)
	}
	plannerOut, err := renderTmpl(modeSeeds["planner"][db.EngagementModeBounty], PlannerVars{Goal: "持续挖掘高危漏洞", DataDir: "/data", Now: "2026-12-24 00:00:00 UTC"})
	if err != nil {
		t.Fatalf("render planner bounty default: %v", err)
	}
	if !strings.Contains(plannerOut, "持续挖掘高危漏洞") {
		t.Fatalf("planner bounty default did not render {{.Goal}}")
	}
	workerOut, err := renderTmpl(modeSeeds["worker"][db.EngagementModeBounty], WorkerVars{ProxyAddr: "127.0.0.1:8788", WorkerName: "work#1", DataDir: "/data", Now: "2026-12-24 00:00:00 UTC"})
	if err != nil {
		t.Fatalf("render worker bounty default: %v", err)
	}

	// Mandatory directives in goals bounty default.
	for _, token := range []string{"continuous", "milestone", "does NOT automatically end", "budget", "stagnation", "exclusions", "rate limits", "time window", "known issues", "scope"} {
		if !strings.Contains(goalsOut, token) {
			t.Fatalf("goals bounty default missing mandatory directive %q", token)
		}
	}

	// Mandatory directives in planner bounty default.
	for _, token := range []string{
		"continuous",
		"milestone",
		"does NOT end",
		"goal_met",
		"budget",
		"stagnation",
		"priority",
		"0-10",
		"exclusions",
		"allowed HTTP methods",
		"rate limits",
		"time window",
		"known issues",
		"scope",
	} {
		if !strings.Contains(plannerOut, token) {
			t.Fatalf("planner bounty default missing mandatory directive %q", token)
		}
	}

	// Mandatory directives in worker bounty default.
	for _, token := range []string{
		"continuous",
		"milestone",
		"not the end of the task",
		"budget",
		"stagnation",
		"exclusions",
		"allowed HTTP methods",
		"rate limits",
		"time window",
		"known issues",
		"scope",
		"insert_assets",
		"record_fact",
		"report_finding",
		"increment",
	} {
		if !strings.Contains(workerOut, token) {
			t.Fatalf("worker bounty default missing mandatory directive %q", token)
		}
	}
}

func TestBountyOverrideAndFallbackPrecedence(t *testing.T) {
	t.Cleanup(func() {
		PromptOverride = nil
		PromptModeOverride = nil
	})

	// 1. PromptModeOverride nil → code-owned bounty default for goals/planner/worker.
	PromptOverride = func(key string) (string, bool) { return "PENTEST-OVR-" + key, true }
	PromptModeOverride = nil

	if got := renderSystemForMode("planner", db.EngagementModeBounty, plannerDefaultTemplate(), PlannerVars{Goal: "G1"}); !strings.Contains(got, "NEVER call goal_met") || !strings.Contains(got, "G1") {
		t.Fatalf("nil PromptModeOverride should fall back to code bounty default, got: %q", got)
	}
	if got := renderSystemForMode("goals", db.EngagementModeBounty, goalsDefaultTemplate(), GoalsVars{}); !strings.Contains(got, "Bug Bounty") {
		t.Fatalf("nil PromptModeOverride for goals should use code bounty default, got: %q", got)
	}
	if got := renderSystemForMode("worker", db.EngagementModeBounty, workerDefaultTemplate(), WorkerVars{}); !strings.Contains(got, "Bug Bounty") {
		t.Fatalf("nil PromptModeOverride for worker should use code bounty default, got: %q", got)
	}

	// 2. PromptModeOverride returns empty / false → code-owned bounty default.
	PromptModeOverride = func(key, mode string) (string, bool) {
		if key == "planner" {
			return "   ", true // whitespace-only treated as empty
		}
		return "", false
	}
	if got := renderSystemForMode("planner", db.EngagementModeBounty, plannerDefaultTemplate(), PlannerVars{Goal: "G2"}); !strings.Contains(got, "NEVER call goal_met") {
		t.Fatalf("blank PromptModeOverride should fall back to bounty default, got: %q", got)
	}

	// 3. PromptModeOverride returns invalid template → falls back to code bounty default.
	PromptModeOverride = func(key, mode string) (string, bool) {
		return "BROKEN {{.DoesNotExist}}", true
	}
	if got := renderSystemForMode("planner", db.EngagementModeBounty, plannerDefaultTemplate(), PlannerVars{Goal: "G3"}); !strings.Contains(got, "NEVER call goal_met") {
		t.Fatalf("broken bounty override should fall back to bounty default, got: %q", got)
	}

	// 4. Valid PromptModeOverride for bounty → honored over code bounty default.
	PromptModeOverride = func(key, mode string) (string, bool) {
		if key == "planner" && mode == db.EngagementModeBounty {
			return "DB-BOUNTY-PLANNER {{.Goal}}", true
		}
		return "", false
	}
	if got := renderSystemForMode("planner", db.EngagementModeBounty, plannerDefaultTemplate(), PlannerVars{Goal: "G4"}); got != "DB-BOUNTY-PLANNER G4" {
		t.Fatalf("valid bounty override not honored: got %q", got)
	}

	// 5. Agent without bounty variant (e.g. mainagent or custom) + no bounty override → falls back to pentest prompt.
	if got := renderSystemForMode("mainagent", db.EngagementModeBounty, "PENTEST-DEF", MainVars{Goal: "G5"}); got != "PENTEST-OVR-mainagent" {
		t.Fatalf("agent without bounty default should fall back to pentest override, got %q", got)
	}
	PromptOverride = nil
	if got := renderSystemForMode("mainagent", db.EngagementModeBounty, "PENTEST-DEF {{.Goal}}", MainVars{Goal: "G6"}); got != "PENTEST-DEF G6" {
		t.Fatalf("agent without bounty default or override should fall back to pentest default, got %q", got)
	}

	// 6. Pentest mode honors PromptModeOverride("planner", "pentest") when legacy PromptOverride is nil.
	PromptModeOverride = func(key, mode string) (string, bool) {
		if key == "planner" && mode == db.EngagementModePentest {
			return "MODE-OVR-PENTEST {{.Goal}}", true
		}
		return "", false
	}
	if got := renderSystemForMode("planner", db.EngagementModePentest, plannerDefaultTemplate(), PlannerVars{Goal: "G7"}); got != "MODE-OVR-PENTEST G7" {
		t.Fatalf("pentest mode with nil PromptOverride should honor PromptModeOverride, got %q", got)
	}
}

func TestCodeOwnedTailsAlwaysPresentAcrossModes(t *testing.T) {
	t.Cleanup(func() {
		PromptOverride = nil
		PromptModeOverride = nil
		OutputLanguage = nil
	})

	PromptOverride = func(key string) (string, bool) { return "BODY-pentest-" + key, true }
	PromptModeOverride = func(key, mode string) (string, bool) { return "BODY-" + mode + "-" + key, true }

	for _, lang := range SupportedOutputLangs {
		OutputLanguage = func() string { return lang }
		marker := langMarker[lang]

		for _, mode := range []string{db.EngagementModePentest, db.EngagementModeRedteam, db.EngagementModeBounty} {
			wantModePrefix := "BODY-pentest-"
			if mode == db.EngagementModeBounty {
				wantModePrefix = "BODY-bounty-"
			}

			// goals with scope tail
			gSys := goalsSystemForMode(mode, "/data", true)
			if !strings.HasPrefix(gSys, wantModePrefix+"goals") {
				t.Fatalf("lang=%s mode=%s goals prefix mismatch: %q", lang, mode, gSys)
			}
			if !strings.Contains(gSys, "add_task_scope") || !strings.Contains(gSys, marker) {
				t.Fatalf("lang=%s mode=%s goals missing code-owned tails: %q", lang, mode, gSys)
			}
			if strings.Index(gSys, marker) <= strings.Index(gSys, "add_task_scope") {
				t.Fatalf("lang=%s mode=%s goals langDirective must come last", lang, mode)
			}

			// planner with artifactSpec + langDirective
			pSys := plannerSystemForMode(mode, "G", "/data", "/work/t1")
			if !strings.HasPrefix(pSys, wantModePrefix+"planner") {
				t.Fatalf("lang=%s mode=%s planner prefix mismatch: %q", lang, mode, pSys)
			}
			if (!strings.Contains(pSys, "Intermediate artifacts rule") && !strings.Contains(pSys, "Regra de artefatos intermediários")) || !strings.Contains(pSys, "/work/t1") || !strings.Contains(pSys, marker) {
				t.Fatalf("lang=%s mode=%s planner missing code-owned tails: %q", lang, mode, pSys)
			}

			// worker with recording ON -> traffic block + artifactSpec + langDirective
			wRec := workerSystemForMode(mode, "127.0.0.1:8788", "/ca.pem", "/data", "/work/t1/i1")
			if !strings.HasPrefix(wRec, wantModePrefix+"worker") {
				t.Fatalf("lang=%s mode=%s worker prefix mismatch: %q", lang, mode, wRec)
			}
			if !strings.Contains(wRec, "traffic_search") || (!strings.Contains(wRec, "Intermediate artifacts rule") && !strings.Contains(wRec, "Regra de artefatos intermediários")) || !strings.Contains(wRec, "/work/t1/i1") || !strings.Contains(wRec, marker) {
				t.Fatalf("lang=%s mode=%s worker(recording) missing code-owned tails: %q", lang, mode, wRec)
			}

			// worker with recording OFF -> no traffic block, still artifactSpec + langDirective
			wNoRec := workerSystemForMode(mode, "127.0.0.1:8788", "", "/data", "/work/t1/i1")
			if strings.Contains(wNoRec, "traffic_search") {
				t.Fatalf("lang=%s mode=%s worker(no recording) must not inject traffic_search", lang, mode)
			}
			if (!strings.Contains(wNoRec, "Intermediate artifacts rule") && !strings.Contains(wNoRec, "Regra de artefatos intermediários")) || !strings.Contains(wNoRec, marker) {
				t.Fatalf("lang=%s mode=%s worker(no recording) missing artifact/lang tails", lang, mode)
			}
		}
	}
}

func TestModePropagationInGoalsPlannerAndWorker(t *testing.T) {
	t.Cleanup(func() {
		PromptOverride = nil
		PromptModeOverride = nil
		OutputLanguage = nil
	})
	PromptOverride = nil
	PromptModeOverride = nil

	// 1. DecomposeGoalsWithProviderForMode propagates bounty vs pentest.
	prov := &captureSystemPromptProvider{}
	DecomposeGoalsWithProviderForMode(context.Background(), prov, db.EngagementModeBounty, t.TempDir(), "持续挖洞", "desc", nil, nil, 0, true, 0, nil)
	if len(prov.lastSystem) == 0 || !strings.Contains(prov.lastSystem[0], "Bug Bounty") {
		t.Fatalf("DecomposeGoalsWithProviderForMode(bounty) did not send bounty prompt: %v", prov.lastSystem)
	}

	prov2 := &captureSystemPromptProvider{}
	DecomposeGoalsWithProvider(context.Background(), prov2, t.TempDir(), "拿下目标", "desc", nil, nil, 0, true, 0, nil)
	if len(prov2.lastSystem) == 0 || strings.Contains(prov2.lastSystem[0], "Bug Bounty") || !strings.Contains(prov2.lastSystem[0], "objective decomposer") {
		t.Fatalf("DecomposeGoalsWithProvider wrapper did not send pentest prompt: %v", prov2.lastSystem)
	}

	// 2. Planner and Worker engagement mode resolver defaults to pentest and maps redteam -> pentest.
	pl := NewPlanner(prov, "m", t.TempDir(), nil, 0, 1)
	if got := pl.engagementMode(); got != db.EngagementModePentest {
		t.Fatalf("default planner engagementMode=%q, want pentest", got)
	}
	pl.SetEngagementMode(func() string { return db.EngagementModeBounty })
	if got := pl.engagementMode(); got != db.EngagementModeBounty {
		t.Fatalf("bounty planner engagementMode=%q, want bounty", got)
	}
	pl.SetEngagementMode(func() string { return db.EngagementModeRedteam })
	if got := pl.engagementMode(); got != db.EngagementModePentest {
		t.Fatalf("redteam planner engagementMode=%q, want pentest", got)
	}

	wk := NewWorker(prov, "m", t.TempDir(), nil, 0, 1)
	if got := wk.engagementMode(); got != db.EngagementModePentest {
		t.Fatalf("default worker engagementMode=%q, want pentest", got)
	}
	wk.SetEngagementMode(func() string { return db.EngagementModeBounty })
	if got := wk.engagementMode(); got != db.EngagementModeBounty {
		t.Fatalf("bounty worker engagementMode=%q, want bounty", got)
	}
	wk.SetEngagementMode(func() string { return "" })
	if got := wk.engagementMode(); got != db.EngagementModePentest {
		t.Fatalf("empty worker engagementMode=%q, want pentest", got)
	}
}

// TestPlannerAndWorkerRenderBountyPromptWithDB verifies end-to-end that
// Planner.Plan and Worker.Execute propagate engagement_mode='bounty' into the
// LLM system prompt alongside code-owned tails and task constraints.
func TestPlannerAndWorkerRenderBountyPromptWithDB(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	prevOverride := PromptOverride
	prevModeOverride := PromptModeOverride
	t.Cleanup(func() {
		PromptOverride = prevOverride
		PromptModeOverride = prevModeOverride
	})
	PromptOverride = nil
	PromptModeOverride = nil

	expID, err := d.CreateExploration("bounty prompt propagation desc", "持续挖掘高价值漏洞")
	if err != nil {
		t.Fatalf("CreateExploration: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	ts := d.Exploration(expID)
	if _, err := ts.AddConstraint("deny", "禁止触碰 outofscope.example.com", "human"); err != nil {
		t.Fatalf("AddConstraint: %v", err)
	}
	intentID, err := ts.AddNode(db.KindIntent, map[string]any{"summary": "深度验证鉴权绕过"}, 9, "running", "planner", nil)
	if err != nil {
		t.Fatalf("AddNode intent: %v", err)
	}
	intentNode, err := ts.GetNode(intentID)
	if err != nil || intentNode == nil {
		t.Fatalf("GetNode intent: %v", err)
	}

	// Planner in bounty mode sends bounty planner prompt + artifactSpec + langDirective + constraintBlock.
	pProv := &captureSystemPromptProvider{}
	pl := NewPlanner(pProv, "test-model", t.TempDir(), nil, 0, 1)
	pl.SetNonStreaming(func() bool { return true })
	pl.SetEngagementMode(func() string { return db.EngagementModeBounty })
	if _, _, err := pl.Plan(context.Background(), 0, nil, ts, "持续挖掘高价值漏洞", nil, nil); err != nil {
		t.Fatalf("Planner.Plan(bounty): %v", err)
	}
	pSys := strings.Join(pProv.lastSystem, "\n")
	for _, want := range []string{"NEVER call goal_met", "priority", "Intermediate artifacts rule", "OUTPUT LANGUAGE RULE", "outofscope.example.com"} {
		if !strings.Contains(pSys, want) {
			t.Fatalf("Planner.Plan(bounty) system prompt missing %q", want)
		}
	}

	// Worker in bounty mode sends bounty worker prompt + workerTrafficBlock + workerArtifactSpec + langDirective + constraintBlock.
	wProv := &captureSystemPromptProvider{}
	wk := NewWorker(wProv, "test-model", t.TempDir(), nil, 0, 1)
	wk.SetNonStreaming(func() bool { return true })
	wk.SetProxy("127.0.0.1:8788", "/ca.pem")
	wk.SetEngagementMode(func() string { return db.EngagementModeBounty })
	if _, _, err := wk.Execute(context.Background(), "work#1", 0, nil, ts, intentNode, nil, nil, nil, nil); err != nil {
		t.Fatalf("Worker.Execute(bounty): %v", err)
	}
	wSys := strings.Join(wProv.lastSystem, "\n")
	for _, want := range []string{"Bug Bounty", "insert_assets", "traffic_search", "Intermediate artifacts rule", "OUTPUT LANGUAGE RULE", "outofscope.example.com"} {
		if !strings.Contains(wSys, want) {
			t.Fatalf("Worker.Execute(bounty) system prompt missing %q", want)
		}
	}
}
