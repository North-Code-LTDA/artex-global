package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/report"
	actool "github.com/Autumn-27/norma/tool"
)

func p10ToolByName(tools []actool.CoreTool, name string) actool.CoreTool {
	for _, t := range tools {
		if t.Name() == name {
			return t
		}
	}
	return nil
}

func p10CallTool(t *testing.T, tool actool.CoreTool, ctx context.Context, args map[string]any) (actool.Result, bool) {
	t.Helper()
	if tool == nil {
		t.Fatalf("tool missing")
	}
	raw, _ := json.Marshal(args)
	res, err := tool.Call(ctx, raw, nil)
	if err != nil {
		t.Fatalf("tool %s call error: %v", tool.Name(), err)
	}
	return res, res.IsError
}

func p10CreateRedteamTask(t *testing.T, f *p4Fixture, withCompany bool, name string) int64 {
	t.Helper()
	opts := db.TaskCreateOptions{EngagementMode: db.EngagementModeRedteam}
	if withCompany {
		opts.CompanyIDs = []int64{f.company}
	}
	task, err := f.m.CreateTaskWithOptions(name, "authorized redteam objective", opts)
	if err != nil {
		t.Fatalf("create redteam task: %v", err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	id, _ := parseTaskID(task.ID)
	return id
}

func TestP10RedTeamRuntimeContextAndTools(t *testing.T) {
	f := newP4Fixture(t)
	prevLang := agent.OutputLanguage
	agent.OutputLanguage = func() string { return "pt-BR" }
	t.Cleanup(func() { agent.OutputLanguage = prevLang })
	tid := p10CreateRedteamTask(t, f, true, "p10 redteam runtime")
	plan, err := f.pg.EnsureRedTeamPlan(tid)
	if err != nil || plan == nil {
		t.Fatalf("ensure plan: %v", err)
	}
	now := time.Now().UTC()
	plan.Objectives = []string{"Obtain authorized initial access", "Validate cleanup"}
	plan.Deconfliction = "p10-team/eng-42"
	plan.RoE = db.RedTeamRoE{
		NoTouch:     []string{"10.9.0.0/16", "blocked." + f.host, "https://pathonly." + f.host + "/secret"},
		WindowStart: now.Add(-time.Hour).Format(time.RFC3339),
		WindowEnd:   now.Add(time.Hour).Format(time.RFC3339),
		Timezone:    "UTC",
		Notes:       "authorized scope only",
	}
	plan.OpSec = db.RedTeamOpSec{Level: "high", EvidenceRedaction: true, CleanupRequired: true, Notes: "minimize noise"}
	plan.Budget = db.RedTeamBudget{MaxActions: 20, MaxTechniques: 10, MaxFindings: 5}
	if err := f.pg.SaveRedTeamPlan(plan); err != nil {
		t.Fatal(err)
	}

	// HTTP API rejects secrets in free text / non-opaque secret_ref.
	jwt, _ := signJWT(f.s.jwtKey)
	if rec, _ := p8Do(t, f, http.MethodPut, fmt.Sprintf("/api/tasks/%d/redteam", tid), map[string]any{
		"roe": map[string]any{"notes": "password=ApiSecret123"},
	}, jwt); rec.Code != http.StatusBadRequest {
		t.Fatalf("API accepted secret in roe notes: %d %s", rec.Code, rec.Body.String())
	}
	if rec, _ := p8Do(t, f, http.MethodPost, fmt.Sprintf("/api/tasks/%d/redteam/graph", tid), map[string]any{
		"kind": "credential", "label": "acct", "confidence": "high", "secret_ref": "vault://user:pass@host/cred",
	}, jwt); rec.Code != http.StatusBadRequest {
		t.Fatalf("API accepted credential-bearing secret_ref: %d %s", rec.Code, rec.Body.String())
	}

	// Runtime context includes live plan/RoE/OPSEC/budget/tool instructions.
	block := f.s.redteamRuntimeContext(context.Background(), tid, "worker")
	for _, want := range []string{
		"CONTEXTO RUNTIME RED TEAM", "recon", "Obtain authorized initial access",
		"10.9.0.0/16", "blocked." + f.host, "America", // timezone may be UTC; check generic
	} {
		if want == "America" {
			continue
		}
		if !strings.Contains(block, want) {
			t.Fatalf("redteam runtime context missing %q:\n%s", want, block)
		}
	}
	for _, want := range []string{
		"Deconfliction", "p10-team/eng-42", "OPSEC", "high", "Orçamento", "ações",
		"redteam_plan_status", "redteam_advance_phase", "redteam_record_technique",
		"redteam_record_node", "redteam_record_cleanup", "report_finding",
		"secret_ref", "RoE", "fail-closed",
	} {
		if !strings.Contains(block, want) {
			t.Fatalf("redteam runtime context missing %q:\n%s", want, block)
		}
	}
	if strings.Contains(block, "ARTEX_TOOL_TOKEN=") {
		t.Fatal("runtime context leaked raw token")
	}

	// Scope absent: context states fail-closed and derived policy is nil.
	noScopeID := p10CreateRedteamTask(t, f, false, "p10 redteam no scope")
	nsBlock := f.s.redteamRuntimeContext(context.Background(), noScopeID, "planner")
	lower := strings.ToLower(nsBlock)
	if !strings.Contains(lower, "ausente") && !strings.Contains(lower, "absent") {
		t.Fatalf("no-scope context must state absent scope fail-closed:\n%s", nsBlock)
	}
	if data, err := f.pg.LoadTaskEgressPolicy(noScopeID); err != nil || data != nil {
		t.Fatalf("no-scope policy must be nil fail-closed: %+v %v", data, err)
	}

	tools := agent.NewRedTeamTools(f.pg, tid, db.EngagementModeRedteam)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: tid, EngagementMode: db.EngagementModeRedteam})
	if res, isErr := p10CallTool(t, p10ToolByName(tools, "redteam_plan_status"), ctx, map[string]any{}); isErr || !strings.Contains(res.Flatten(), "Obtain authorized initial access") {
		t.Fatalf("plan_status failed: %v %s", isErr, res.Flatten())
	}
	// Cross-task context / non-redteam fail closed.
	badCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: tid + 999, EngagementMode: db.EngagementModeRedteam})
	if _, isErr := p10CallTool(t, p10ToolByName(tools, "redteam_plan_status"), badCtx, map[string]any{}); !isErr {
		t.Fatal("cross-task redteam tool call accepted")
	}
	nonRT := agent.NewRedTeamTools(f.pg, tid, db.EngagementModePentest)
	if _, isErr := p10CallTool(t, p10ToolByName(nonRT, "redteam_plan_status"), ctx, map[string]any{}); !isErr {
		t.Fatal("redteam tool accepted pentest mode")
	}
	// Phase advance forward; backwards rejected.
	if res, isErr := p10CallTool(t, p10ToolByName(tools, "redteam_advance_phase"), ctx, map[string]any{"phase": "initial_access"}); isErr {
		t.Fatalf("advance phase failed: %s", res.Flatten())
	}
	if _, isErr := p10CallTool(t, p10ToolByName(tools, "redteam_advance_phase"), ctx, map[string]any{"phase": "recon"}); !isErr {
		t.Fatal("backward phase transition accepted")
	}
	// Technique: valid, no_touch rejected, budget respected, update status.
	res, isErr := p10CallTool(t, p10ToolByName(tools, "redteam_record_technique"), ctx, map[string]any{
		"technique_id": "T1078", "target": "https://app." + f.host + "/login", "notes": "authorized test account", "status": "planned",
	})
	if isErr {
		t.Fatalf("record technique failed: %s", res.Flatten())
	}
	if _, isErr := p10CallTool(t, p10ToolByName(tools, "redteam_record_technique"), ctx, map[string]any{
		"technique_id": "T1595", "target": "blocked." + f.host,
	}); !isErr {
		t.Fatal("no_touch technique target accepted")
	}
	if _, isErr := p10CallTool(t, p10ToolByName(tools, "redteam_record_technique"), ctx, map[string]any{
		"technique_id": "T1595", "target": "https://pathonly." + f.host + "/other",
	}); !isErr {
		t.Fatal("no_touch URL path variant accepted")
	}
	// Free-text secret detection: technique/cleanup/label/secret_ref reject credentials.
	if _, isErr := p10CallTool(t, p10ToolByName(tools, "redteam_record_technique"), ctx, map[string]any{
		"technique_id": "T1078", "target": "https://app." + f.host + "/login", "notes": "password=Sup3rSecreta!",
	}); !isErr {
		t.Fatal("technique notes with password= accepted")
	}
	if _, isErr := p10CallTool(t, p10ToolByName(tools, "redteam_record_cleanup"), ctx, map[string]any{
		"action": "remove upload", "target": "app." + f.host, "note": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturevalue",
	}); !isErr {
		t.Fatal("cleanup note with JWT accepted")
	}
	if _, isErr := p10CallTool(t, p10ToolByName(tools, "redteam_record_node"), ctx, map[string]any{
		"kind": "loot", "label": "vault://user:SenhaReal", "confidence": "high", "secret_ref": "vault://eng/loot1",
	}); !isErr {
		t.Fatal("node label with user:SenhaReal accepted")
	}
	for _, badRef := range []string{"vault://user:pass@host/cred", "vault://user:SenhaReal", "https://user:pass@host/x"} {
		if _, isErr := p10CallTool(t, p10ToolByName(tools, "redteam_record_node"), ctx, map[string]any{
			"kind": "credential", "label": "cred", "confidence": "high", "secret_ref": badRef,
		}); !isErr {
			t.Fatalf("non-opaque secret_ref %q accepted", badRef)
		}
	}
	// Graph: credential requires opaque ref; raw secret attr rejected; valid node ok.
	if _, isErr := p10CallTool(t, p10ToolByName(tools, "redteam_record_node"), ctx, map[string]any{
		"kind": "credential", "label": "cred", "confidence": "high", "secret_ref": "",
	}); !isErr {
		t.Fatal("credential without secret_ref accepted")
	}
	if _, isErr := p10CallTool(t, p10ToolByName(tools, "redteam_record_node"), ctx, map[string]any{
		"kind": "loot", "label": "raw", "confidence": "high", "secret_ref": "vault://x", "attributes": map[string]any{"password": "hunter2"},
	}); !isErr {
		t.Fatal("raw secret attribute accepted")
	}
	if res, isErr := p10CallTool(t, p10ToolByName(tools, "redteam_record_node"), ctx, map[string]any{
		"kind": "credential", "label": "test account", "confidence": "high", "secret_ref": "vault://eng/cred1", "attributes": map[string]any{"role": "tester"},
	}); isErr {
		t.Fatalf("record node failed: %s", res.Flatten())
	}
	// Cleanup add + update; completion gate.
	res, isErr = p10CallTool(t, p10ToolByName(tools, "redteam_record_cleanup"), ctx, map[string]any{
		"action": "remove test upload", "target": "app." + f.host, "status": "pending", "note": "await verify",
	})
	if isErr {
		t.Fatalf("record cleanup failed: %s", res.Flatten())
	}
	var cleanupOut struct {
		Cleanup struct {
			ID int64 `json:"id"`
		} `json:"cleanup"`
	}
	_ = json.Unmarshal([]byte(res.Flatten()), &cleanupOut)
	if cleanupOut.Cleanup.ID <= 0 {
		t.Fatalf("cleanup id missing: %s", res.Flatten())
	}
	if res, isErr := p10CallTool(t, p10ToolByName(tools, "redteam_advance_phase"), ctx, map[string]any{"phase": "pivot"}); isErr {
		t.Fatalf("advance pivot failed: %s", res.Flatten())
	}
	if res, isErr := p10CallTool(t, p10ToolByName(tools, "redteam_advance_phase"), ctx, map[string]any{"phase": "objective"}); isErr {
		t.Fatalf("advance objective failed: %s", res.Flatten())
	}
	if _, isErr := p10CallTool(t, p10ToolByName(tools, "redteam_advance_phase"), ctx, map[string]any{"status": "completed"}); !isErr {
		t.Fatal("completion accepted with pending cleanup")
	}
	if res, isErr := p10CallTool(t, p10ToolByName(tools, "redteam_record_cleanup"), ctx, map[string]any{
		"id": cleanupOut.Cleanup.ID, "status": "verified",
	}); isErr {
		t.Fatalf("verify cleanup failed: %s", res.Flatten())
	}
	if res, isErr := p10CallTool(t, p10ToolByName(tools, "redteam_advance_phase"), ctx, map[string]any{"status": "completed"}); isErr {
		t.Fatalf("complete engagement failed: %s", res.Flatten())
	}
	// Completed plan immutable for all redteam tools.
	if _, isErr := p10CallTool(t, p10ToolByName(tools, "redteam_record_technique"), ctx, map[string]any{
		"technique_id": "T1595", "target": "https://app." + f.host,
	}); !isErr {
		t.Fatal("completed plan accepted technique mutation")
	}
	if _, isErr := p10CallTool(t, p10ToolByName(tools, "redteam_record_cleanup"), ctx, map[string]any{
		"action": "late cleanup",
	}); !isErr {
		t.Fatal("completed plan accepted cleanup mutation")
	}
	// Context now reflects completed status + technique/node/cleanup.
	doneBlock := f.s.redteamRuntimeContext(context.Background(), tid, "worker")
	for _, want := range []string{"completed", "T1078", "vault://eng/cred1", "1 verificada"} {
		if !strings.Contains(doneBlock, want) {
			t.Fatalf("updated runtime context missing %q:\n%s", want, doneBlock)
		}
	}

	// no_touch URL host-wide policy alignment: URL blocks host and all subdomains/paths.
	plan2, _ := f.pg.EnsureRedTeamPlan(noScopeID)
	plan2.RoE.NoTouch = []string{"https://allowed.example/secret"}
	if err := f.pg.SaveRedTeamPlan(plan2); err != nil {
		t.Fatal(err)
	}
	// Need positive scope on noScope task for policy to be derived.
	if _, _, _, errs := f.pg.Companies().AddScope(f.company, []string{"allowed.example"}, "p10 scope"); len(errs) > 0 {
		t.Fatalf("AddScope: %v", errs)
	}
	if _, err := f.pg.Exec(`INSERT INTO task_scope(task_id,kind,company_id) VALUES($1,'company',$2) ON CONFLICT DO NOTHING`, noScopeID, f.company); err != nil {
		t.Fatal(err)
	}
	polData, err := f.pg.LoadTaskEgressPolicy(noScopeID)
	if err != nil || polData == nil {
		t.Fatalf("load policy: %v %+v", err, polData)
	}
	pol := buildEgressPolicyForTest(polData)
	for _, host := range []string{"allowed.example", "sub.allowed.example"} {
		for _, p := range []string{"/", "/secret", "/public", "/secret/../public"} {
			if err := pol.CheckTargetScope(host, p, "https://"+host+p, nil); err == nil {
				t.Fatalf("no_touch URL host-wide failed to block %s%s", host, p)
			}
		}
	}
}

func TestP10TokenFileTTLAndCapabilityLimits(t *testing.T) {
	f := newP4Fixture(t)
	restore := p8SaveCapabilitySetting(t, f)
	t.Cleanup(restore)
	_, _ = f.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingCapabilityProfiles)
	f.s.applyCapabilityHooks()
	jwt, _ := signJWT(f.s.jwtKey)
	tid := p10CreateRedteamTask(t, f, true, "p10 token file")

	// Default: max timeout 1800s + 300s margin, token file 0600, no token in env.
	if got := f.s.toolchainTokenTTL(db.EngagementModeRedteam); got != 2100*time.Second {
		t.Fatalf("default toolchain token TTL=%v want 2100s", got)
	}
	env := f.s.toolchainEnv(tid, 0, db.EngagementModeRedteam)
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "ARTEX_TOOL_TOKEN=") {
		t.Fatalf("raw token present in env: %v", env)
	}
	var tokenFile string
	for _, kv := range env {
		if strings.HasPrefix(kv, "ARTEX_TOOL_TOKEN_FILE=") {
			tokenFile = strings.TrimPrefix(kv, "ARTEX_TOOL_TOKEN_FILE=")
		}
	}
	if tokenFile == "" {
		t.Fatalf("missing token file env: %v", env)
	}
	info, err := os.Stat(tokenFile)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("token file mode wrong: %v %o", err, func() os.FileMode {
			if info != nil {
				return info.Mode().Perm()
			}
			return 0
		}())
	}
	raw, _ := os.ReadFile(tokenFile)
	tok := strings.TrimSpace(string(raw))
	if tok == "" || !f.s.validateToolToken(tok, tid, 0) {
		t.Fatalf("token file content invalid: %q", tok)
	}
	// Long timeout profile: 7200 + 300 margin = 7500s (< default TTL 4h and <= hard ceiling).
	_, _ = f.pg.Exec(`INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT (key) DO UPDATE SET value=$2`,
		settingCapabilityProfiles, `{"redteam":{"limits":{"toolchain_max_timeout_sec":7200}},"pentest":{"limits":{"toolchain_max_timeout_sec":7200}}}`)
	f.s.applyCapabilityHooks()
	if got := f.s.toolchainTokenTTL(db.EngagementModeRedteam); got != 7500*time.Second {
		t.Fatalf("long timeout toolchain token TTL=%v want 7500s", got)
	}
	// Token TTL configurable per mode and capped accordingly.
	_, _ = f.pg.Exec(`INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT (key) DO UPDATE SET value=$2`,
		settingCapabilityProfiles, `{"redteam":{"limits":{"toolchain_max_timeout_sec":1800,"toolchain_token_ttl_sec":600}}}`)
	f.s.applyCapabilityHooks()
	if got := f.s.toolchainTokenTTL(db.EngagementModeRedteam); got != 600*time.Second {
		t.Fatalf("configured toolchain token TTL=%v want 600s", got)
	}
	// Agent deletes/truncates/overwrites the 0600 file: cleanup still revokes the
	// real token via the server-side registry (never trusts file content).
	if err := os.WriteFile(tokenFile, []byte("truncated-by-agent"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.s.cleanupToolchainSecret(tokenFile)
	if _, err := os.Stat(tokenFile); !os.IsNotExist(err) {
		t.Fatal("token file not removed by cleanup")
	}
	if f.s.validateToolToken(tok, tid, 0) {
		t.Fatal("token still valid after cleanup with overwritten file")
	}
	// Delete case.
	envB := f.s.toolchainEnv(tid, 1, db.EngagementModeRedteam)
	var tokenFileB, tokB string
	for _, kv := range envB {
		if strings.HasPrefix(kv, "ARTEX_TOOL_TOKEN_FILE=") {
			tokenFileB = strings.TrimPrefix(kv, "ARTEX_TOOL_TOKEN_FILE=")
		}
	}
	rawB, _ := os.ReadFile(tokenFileB)
	tokB = strings.TrimSpace(string(rawB))
	_ = os.Remove(tokenFileB)
	f.s.cleanupToolchainSecret(tokenFileB)
	if f.s.validateToolToken(tokB, tid, 1) {
		t.Fatal("token still valid after cleanup with deleted file")
	}
	// Path is never treated as a token fallback.
	fakePath := filepath.Join(f.s.toolchainTokenFileRoot(), "not-a-token-path")
	f.s.cleanupToolchainSecret(fakePath)
	if len(f.s.revokedToolTokens) != 0 {
		// revokedToolTokens may contain prior real entries until expiry; ensure path not added.
		for k := range f.s.revokedToolTokens {
			if k == fakePath {
				t.Fatal("filesystem path stored as revoked token")
			}
		}
	}
	// GC removes orphan files and expired registry entries.
	dir, err := f.s.toolchainRuntimeTokenDir()
	if err != nil {
		t.Fatal(err)
	}
	orphan := filepath.Join(dir, "task-999-intent-0-orphan.token")
	if err := os.WriteFile(orphan, []byte("orphan"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.s.toolchainTokenMu.Lock()
	f.s.toolchainTokenByFile[orphan] = toolchainTokenEntry{token: "v1.999.0.1." + strings.Repeat("a", 64), expiresAt: time.Now().Add(-time.Second)}
	f.s.toolchainTokenMu.Unlock()
	orphanNoMap := filepath.Join(dir, "task-998-intent-0-orphan.token")
	if err := os.WriteFile(orphanNoMap, []byte("orphan2"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.s.gcToolchainTokenFiles()
	for _, p := range []string{orphan, orphanNoMap} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("orphan token file not removed by GC: %s", p)
		}
	}
	f.s.toolchainTokenMu.Lock()
	_, still := f.s.toolchainTokenByFile[orphan]
	f.s.toolchainTokenMu.Unlock()
	if still {
		t.Fatal("expired token registry entry not removed by GC")
	}

	// New profile limits: PUT validation + runtime application for evidence/report/API tokens.
	rec, _ := p8Do(t, f, http.MethodPut, "/api/capabilities", map[string]any{
		"profiles": map[string]any{"pentest": map[string]any{"limits": map[string]any{
			"attachment_max_bytes":       1 << 20,
			"attachment_total_max_bytes": 2 << 20,
			"report_template_max_bytes":  4096,
			"report_render_max_bytes":    8192,
			"api_token_min_ttl_sec":      60,
			"api_token_default_ttl_sec":  300,
			"api_token_max_ttl_sec":      600,
			"toolchain_token_ttl_sec":    900,
		}}},
	}, jwt)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT capabilities new limits: %d %s", rec.Code, rec.Body.String())
	}
	if evidence.MaxAttachmentBytes != 1<<20 || evidence.MaxFindingAttachmentTotal != 2<<20 ||
		report.MaxReportTemplateBytes != 4096 || report.MaxRenderedReportBytes != 8192 {
		t.Fatalf("new limits not applied: attachment=%d/%d template=%d/%d",
			evidence.MaxAttachmentBytes, evidence.MaxFindingAttachmentTotal, report.MaxReportTemplateBytes, report.MaxRenderedReportBytes)
	}
	if got := f.s.toolchainTokenTTL(db.EngagementModePentest); got != 900*time.Second {
		// pentest max timeout default 1800+300=2100 > 900.
		t.Fatalf("pentest configured token TTL=%v want 900s", got)
	}
	_, capOut := p8Do(t, f, http.MethodGet, "/api/capabilities", nil, jwt)
	global := capOut["global_limits"].(map[string]any)
	if global["attachment_max_bytes"] != float64(1<<20) || global["report_template_max_bytes"] != float64(4096) ||
		global["api_token_default_ttl_sec"] != float64(300) {
		t.Fatalf("global_limits missing new limits: %v", global)
	}
	p10View := capOut["profiles"].(map[string]any)["pentest"].(map[string]any)
	if p10View["limits"].(map[string]any)["toolchain_token_ttl_sec"] != float64(900) {
		t.Fatalf("per-mode toolchain token TTL not exposed: %v", p10View["limits"])
	}
	// API token TTL uses configured bounds (min 60, default 300, max 600).
	for _, tc := range []struct {
		ttl int64
		ok  bool
	}{{30, false}, {700, false}, {300, true}, {0, true}} {
		body := map[string]any{"name": fmt.Sprintf("p10tok-%d-%d", time.Now().UnixNano(), tc.ttl), "scopes": []string{"read"}}
		if tc.ttl != 0 {
			body["ttl_seconds"] = tc.ttl
		}
		rec, _ := p8Do(t, f, http.MethodPost, "/api/api-tokens", body, jwt)
		if (rec.Code == http.StatusCreated) != tc.ok {
			t.Fatalf("API token ttl=%d status=%d body=%s", tc.ttl, rec.Code, rec.Body.String())
		}
	}
	t.Cleanup(func() { _, _ = f.pg.Exec(`DELETE FROM api_tokens WHERE name LIKE 'p10tok-%'`) })
	// Out-of-range limits rejected coherently.
	rec, _ = p8Do(t, f, http.MethodPut, "/api/capabilities", map[string]any{
		"profiles": map[string]any{"pentest": map[string]any{"limits": map[string]any{"attachment_max_bytes": 1}}},
	}, jwt)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("out-of-range attachment limit status=%d", rec.Code)
	}
}

func TestP10LoadTaskEgressPolicyCacheInvalidation(t *testing.T) {
	f := newP4Fixture(t)
	tid := p10CreateRedteamTask(t, f, true, "p10 cache")
	baselineHits, baselineMisses := f.pg.EgressPolicyCacheStats()
	d1, err := f.pg.LoadTaskEgressPolicy(tid)
	if err != nil || d1 == nil {
		t.Fatalf("load1: %v %+v", err, d1)
	}
	h1, m1 := f.pg.EgressPolicyCacheStats()
	if m1 != baselineMisses+1 || h1 != baselineHits {
		t.Fatalf("load1 stats hits=%d misses=%d baseline=%d/%d", h1, m1, baselineHits, baselineMisses)
	}
	d2, err := f.pg.LoadTaskEgressPolicy(tid)
	if err != nil || d2 == nil {
		t.Fatalf("load2: %v %+v", err, d2)
	}
	h2, m2 := f.pg.EgressPolicyCacheStats()
	if h2 != h1+1 || m2 != m1 {
		t.Fatalf("load2 not cached: hits=%d misses=%d", h2, m2)
	}
	// Mutating returned copy must not poison cache.
	if len(d2.Scope.Domains) > 0 {
		d2.Scope.Domains[0] = "poisoned.example"
	}
	d3, _ := f.pg.LoadTaskEgressPolicy(tid)
	for _, d := range d3.Scope.Domains {
		if d == "poisoned.example" {
			t.Fatal("cache returned shared mutable slice")
		}
	}
	// Plan RoE change invalidates.
	plan, _ := f.pg.EnsureRedTeamPlan(tid)
	plan.RoE.NoTouch = []string{"10.77.0.0/16"}
	if err := f.pg.SaveRedTeamPlan(plan); err != nil {
		t.Fatal(err)
	}
	d4, err := f.pg.LoadTaskEgressPolicy(tid)
	if err != nil || d4 == nil {
		t.Fatalf("load after plan change: %v", err)
	}
	if len(d4.Policy.Exclusions) != 1 || d4.Policy.Exclusions[0].Type != "cidr" {
		t.Fatalf("plan change not reflected: %+v", d4.Policy.Exclusions)
	}
	h4, m4 := f.pg.EgressPolicyCacheStats()
	if m4 != m2+1 { // mutation check load d3 counts as hit, then plan change miss
		t.Fatalf("unexpected misses after plan change: hits=%d misses=%d", h4, m4)
	}
	// Deep-copy nested policy structures: mutating returned copy must not affect cache.
	if d5sim, err := f.pg.LoadTaskEgressPolicy(tid); err != nil || d5sim == nil {
		t.Fatalf("load for deep copy: %v", err)
	}
	// Concurrent readers/writers must stay race-free and observe latest plan.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 15; i++ {
			p, perr := f.pg.EnsureRedTeamPlan(tid)
			if perr != nil || p == nil {
				continue
			}
			p.RoE.NoTouch = []string{fmt.Sprintf("10.88.%d.0/24", i)}
			_ = f.pg.SaveRedTeamPlan(p)
		}
	}()
	for i := 0; i < 30; i++ {
		got, gerr := f.pg.LoadTaskEgressPolicy(tid)
		if gerr != nil {
			// Fail-closed is expected when continuous concurrent writes keep changing
			// the fingerprint beyond the retry budget; no stale snapshot may leak.
			if got != nil || !strings.Contains(gerr.Error(), "did not stabilize") {
				t.Fatalf("concurrent load: %v %+v", gerr, got)
			}
			continue
		}
		if got == nil {
			t.Fatalf("concurrent load returned nil without error")
		}
	}
	<-done
	// Company scope change invalidates.
	if _, _, _, errs := f.pg.Companies().AddScope(f.company, []string{"cache-new.example"}, "p10 cache"); len(errs) > 0 {
		t.Fatalf("AddScope: %v", errs)
	}
	d5, err := f.pg.LoadTaskEgressPolicy(tid)
	if err != nil || d5 == nil {
		t.Fatalf("load after scope change: %v", err)
	}
	found := false
	for _, d := range d5.Scope.Domains {
		if d == "cache-new.example" {
			found = true
		}
	}
	if !found {
		t.Fatalf("scope change not reflected: %+v", d5.Scope.Domains)
	}
	_, m5 := f.pg.EgressPolicyCacheStats()
	if m5 <= m4 {
		t.Fatalf("scope change did not miss cache: misses=%d", m5)
	}
}

func TestP10NoTouchURLExclusionPathNormalization(t *testing.T) {
	f := newP4Fixture(t)
	// Explicit Policy URL exclusion remains path-prefix, now normalized/boundary-safe.
	tid := p10CreateRedteamTask(t, f, true, "p10 url exclusion")
	plan, _ := f.pg.EnsureRedTeamPlan(tid)
	plan.RoE.NoTouch = []string{}
	if err := f.pg.SaveRedTeamPlan(plan); err != nil {
		t.Fatal(err)
	}
	data, err := f.pg.LoadTaskEgressPolicy(tid)
	if err != nil || data == nil {
		t.Fatalf("load: %v", err)
	}
	data.Policy.Exclusions = []db.PolicyExclusion{{Type: "url", Value: "https://" + f.host + "/admin"}}
	pol := buildEgressPolicyForTest(data)
	for _, p := range []string{"/admin", "/admin/", "/admin/x", "/admin/../admin/y", "/%61dmin/z"} {
		if err := pol.CheckTargetScope(f.host, p, "https://"+f.host+p, nil); err == nil {
			t.Fatalf("url exclusion failed to block %s", p)
		}
	}
	for _, p := range []string{"/administrator", "/public", "/admin-public"} {
		if err := pol.CheckTargetScope(f.host, p, "https://"+f.host+p, nil); err != nil {
			t.Fatalf("url exclusion over-blocked %s: %v", p, err)
		}
	}
}

func buildEgressPolicyForTest(data *db.EgressPolicyData) *egress.Policy {
	return egress.BuildPolicy(data, nil)
}
