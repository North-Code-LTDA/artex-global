package server

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/sandbox"
)

func TestP8PerModeOverridesGlobalKnobsFeatureHooksAndKillSwitch(t *testing.T) {
	f := newP4Fixture(t)
	restore := p8SaveCapabilitySetting(t, f)
	t.Cleanup(restore)
	_, _ = f.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingCapabilityProfiles)
	f.s.applyCapabilityHooks()
	jwt, _ := signJWT(f.s.jwtKey)

	rec, _ := p8Do(t, f, http.MethodPut, "/api/capabilities", map[string]any{
		"profiles": map[string]any{
			"pentest": map[string]any{
				"features": map[string]any{
					"web_search":        false,
					"mcp_tools":         false,
					"non_proxy_tools":   false,
					"interactive_shell": false,
					"background_tasks":  false,
				},
				"limits": map[string]any{
					"campaign_planner_context_bytes": 50000,
					"sandbox_max_timeout_sec":        3600,
					"auto_bind_max_per_finding":      60,
					"auto_bind_prefilter_limit":      20000,
				},
			},
			"redteam": map[string]any{
				"limits": map[string]any{
					"campaign_worker_context_bytes": 10000,
					"confined_file_max_bytes":       128 << 20,
					"auto_bind_prefilter_limit":     25000,
				},
			},
		},
	}, jwt)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT capabilities: %d %s", rec.Code, rec.Body.String())
	}

	// Feature overrides are read by capabilityFeatureEnabled and the agent hook
	// for the selected mode only (pentest off, redteam still default on for
	// MCP/web_search/non_proxy; interactive_shell/background_tasks are
	// unsupported in the P11 sandbox for every mode).
	for _, feat := range []string{"web_search", "mcp_tools", "non_proxy_tools"} {
		if f.s.capabilityFeatureEnabled(feat, db.EngagementModePentest) {
			t.Fatalf("pentest feature %s override false not effective", feat)
		}
		if agent.CapabilityFeatureEnabled(feat, db.EngagementModePentest) {
			t.Fatalf("agent hook did not see pentest feature %s=false", feat)
		}
		if !f.s.capabilityFeatureEnabled(feat, db.EngagementModeRedteam) {
			t.Fatalf("redteam feature %s must remain enabled", feat)
		}
	}
	for _, feat := range []string{"interactive_shell", "background_tasks"} {
		for _, mode := range []string{db.EngagementModePentest, db.EngagementModeRedteam} {
			if f.s.capabilityFeatureEnabled(feat, mode) || agent.CapabilityFeatureEnabled(feat, mode) {
				t.Fatalf("sandbox-unsupported feature %s must stay disabled in %s", feat, mode)
			}
		}
	}
	// Global knobs use the conservative minimum across mode profiles:
	// pentest planner=50000 cannot raise above other modes' default 24000;
	// redteam worker=10000 lowers the global effective cap to 10000.
	if agent.CampaignPlannerContextMaxBytes != 24000 || agent.CampaignWorkerContextMaxBytes != 10000 {
		t.Fatalf("campaign context global min not applied: %d/%d", agent.CampaignPlannerContextMaxBytes, agent.CampaignWorkerContextMaxBytes)
	}
	// Per-mode knobs resolve with the task mode, not a global max.
	if agent.ConfinedFileLimitForMode(db.EngagementModeRedteam) != 128<<20 ||
		agent.ConfinedFileLimitForMode(db.EngagementModeBounty) != 64<<20 {
		t.Fatalf("per-mode confined file limits wrong: redteam=%d bounty=%d",
			agent.ConfinedFileLimitForMode(db.EngagementModeRedteam), agent.ConfinedFileLimitForMode(db.EngagementModeBounty))
	}
	if agent.SandboxMaxTimeoutForMode(db.EngagementModePentest) != 3600*time.Second ||
		agent.SandboxMaxTimeoutForMode(db.EngagementModeBounty) != 1800*time.Second {
		t.Fatalf("per-mode sandbox timeout wrong: pentest=%v bounty=%v",
			agent.SandboxMaxTimeoutForMode(db.EngagementModePentest), agent.SandboxMaxTimeoutForMode(db.EngagementModeBounty))
	}
	if evidence.MaxAutoBindPerFinding != 25 || evidence.AutoBindPrefilterLimit != 10000 {
		t.Fatalf("auto-bind global min wrong: %d/%d", evidence.MaxAutoBindPerFinding, evidence.AutoBindPrefilterLimit)
	}
	// GET /api/capabilities exposes global_limits and normalizes per-mode views
	// for global knobs so advertised limits equal the effective runtime values.
	_, capOut := p8Do(t, f, http.MethodGet, "/api/capabilities", nil, jwt)
	globalLimits, _ := capOut["global_limits"].(map[string]any)
	if globalLimits["campaign_planner_context_bytes"] != float64(24000) ||
		globalLimits["campaign_worker_context_bytes"] != float64(10000) ||
		globalLimits["auto_bind_max_per_finding"] != float64(25) ||
		globalLimits["auto_bind_prefilter_limit"] != float64(10000) {
		t.Fatalf("global_limits wrong: %v", capOut["global_limits"])
	}
	pentestView := capOut["profiles"].(map[string]any)["pentest"].(map[string]any)
	if pentestView["limits"].(map[string]any)["campaign_planner_context_bytes"] != float64(24000) ||
		pentestView["limits"].(map[string]any)["sandbox_max_timeout_sec"] != float64(3600) {
		t.Fatalf("pentest view limits mismatch: %v", pentestView["limits"])
	}
	bountyView := capOut["profiles"].(map[string]any)["bounty"].(map[string]any)
	if bountyView["limits"].(map[string]any)["confined_file_max_bytes"] != float64(64<<20) ||
		bountyView["limits"].(map[string]any)["sandbox_max_timeout_sec"] != float64(1800) {
		t.Fatalf("bounty per-mode view wrong: %v", bountyView["limits"])
	}
	// Background tasks are disabled in every sandboxed mode; web_search follows
	// the per-mode capability override.
	if !agent.BackgroundTasksDisabled(db.EngagementModePentest) || !agent.BackgroundTasksDisabled(db.EngagementModeRedteam) {
		t.Fatal("background_tasks must be disabled in the rootless sandbox for all modes")
	}
	if !agent.WebSearchDisabled(db.EngagementModePentest) || agent.WebSearchDisabled(db.EngagementModeRedteam) {
		t.Fatal("web_search disabled helper wrong for override mode")
	}

	// Kill switch disables egress-capable features in every mode.
	_ = f.pg.SetBool(settingEgressKillSwitch, true)
	t.Cleanup(func() { _ = f.pg.SetBool(settingEgressKillSwitch, false) })
	for _, mode := range []string{db.EngagementModeBounty, db.EngagementModePentest, db.EngagementModeRedteam} {
		for _, feat := range []string{CapFeatureWebSearch, CapFeatureMCPTools, CapFeatureNonProxyTools, CapFeatureToolchain, CapFeatureActiveTools} {
			if f.s.capabilityFeatureEnabled(feat, mode) {
				t.Fatalf("kill switch did not disable %s in %s", feat, mode)
			}
		}
	}
	if agent.CapabilityFeatureEnabled(agent.CapFeatureWebSearch, db.EngagementModePentest) {
		t.Fatal("agent hook did not reflect kill switch for web_search")
	}
	_ = f.pg.SetBool(settingEgressKillSwitch, false)
}

func TestP8PentestRedteamRoEPolicyToolchainEnvAndEndToEnd(t *testing.T) {
	f := newP4Fixture(t)
	restore := p8SaveCapabilitySetting(t, f)
	t.Cleanup(restore)
	_, _ = f.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingCapabilityProfiles)
	f.s.applyCapabilityHooks()
	// Allow the loopback upstream IP in company scope so the pinned proxy can
	// dial the local httptest upstream while still enforcing scope/redirects.
	if _, _, _, errs := f.pg.Companies().AddScope(f.company, []string{"127.0.0.1/32"}, "p8 local upstream"); len(errs) > 0 {
		t.Fatalf("AddScope local: %v", errs)
	}
	// Bounty env must still never expose wrapper credentials/API URL (broker only).
	bountyEnv := f.s.toolchainEnv(f.taskID, 0, db.EngagementModeBounty)
	joinedBounty := strings.Join(bountyEnv, "\n")
	if strings.Contains(joinedBounty, "ARTEX_TOOL_TOKEN=") || strings.Contains(joinedBounty, "ARTEX_TOOL_API_URL=") {
		t.Fatalf("bounty toolchainEnv exposed broker-provided credentials: %v", bountyEnv)
	}
	if !strings.Contains(joinedBounty, "ARTEX_TASK_ID=") {
		t.Fatalf("bounty toolchainEnv missing task id: %v", bountyEnv)
	}

	// Fake httpx binary (never hits network; exercises authorize/exec plumbing).
	binDir := testTempDir(t)
	writeFakeTool(t, binDir, "httpx", `echo "args:$@"; echo "proxy:${HTTP_PROXY:-none}"; echo '{"url":"https://observed.example/x","status_code":200}'`)
	oldBin := toolchainBinDir
	toolchainBinDir = binDir
	t.Cleanup(func() { toolchainBinDir = oldBin })

	t.Setenv("ARTEX_API_URL", "")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = io.WriteString(w, "pentest-proxy-ok")
		case "/redir-out":
			http.Redirect(w, r, "http://evil.example/steal", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)
	upPort := upURL.Port()

	mkTask := func(mode string) (int64, *Task) {
		task, err := f.m.CreateTaskWithOptions("p8 roe "+mode, "goal", db.TaskCreateOptions{
			EngagementMode: mode, CompanyIDs: []int64{f.company},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = f.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
		id, _ := parseTaskID(task.ID)
		return id, task
	}
	for _, mode := range []string{db.EngagementModePentest, db.EngagementModeRedteam} {
		tid, _ := mkTask(mode)
		data, err := f.pg.LoadTaskEgressPolicy(tid)
		if err != nil || data == nil {
			t.Fatalf("%s derived RoE policy missing: %v %v", mode, data, err)
		}
		if len(data.Scope.Domains) == 0 || len(data.Scope.Networks) == 0 {
			t.Fatalf("%s derived scope incomplete: %+v", mode, data.Scope)
		}
		if data.Policy.AllowedMethods != nil || len(data.Policy.RateLimits) != 0 || len(data.Policy.Exclusions) != 0 ||
			data.Policy.Window.StartAt != "" || data.Policy.Window.EndAt != "" {
			t.Fatalf("%s inherited artificial bounty restrictions: %+v", mode, data.Policy)
		}
		// Env provides a 0600 token FILE (never the raw token) + loopback API URL
		// for non-sandboxed runs.
		env := f.s.toolchainEnv(tid, 0, mode)
		var tokenFile, apiURL string
		for _, kv := range env {
			if strings.HasPrefix(kv, "ARTEX_TOOL_TOKEN=") {
				t.Fatalf("%s toolchainEnv leaked raw token in env: %v", mode, env)
			}
			if strings.HasPrefix(kv, "ARTEX_TOOL_TOKEN_FILE=") {
				tokenFile = strings.TrimPrefix(kv, "ARTEX_TOOL_TOKEN_FILE=")
			}
			if strings.HasPrefix(kv, "ARTEX_TOOL_API_URL=") {
				apiURL = strings.TrimPrefix(kv, "ARTEX_TOOL_API_URL=")
			}
		}
		if tokenFile == "" || apiURL != "http://127.0.0.1:8787" {
			t.Fatalf("%s toolchainEnv missing token file/api url: %v", mode, env)
		}
		info, statErr := os.Stat(tokenFile)
		if statErr != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s token file missing or wrong mode: %v mode=%o", mode, statErr, func() os.FileMode {
				if info != nil {
					return info.Mode().Perm()
				}
				return 0
			}())
		}
		rawTok, readErr := os.ReadFile(tokenFile)
		if readErr != nil {
			t.Fatalf("%s read token file: %v", mode, readErr)
		}
		toolToken := strings.TrimSpace(string(rawTok))
		if toolToken == "" {
			t.Fatalf("%s token file empty", mode)
		}
		if !strings.Contains(strings.Join(env, "\n"), "ARTEX_TOOL_TIMEOUT=300") {
			t.Fatalf("%s toolchainEnv missing default timeout: %v", mode, env)
		}
		if !f.s.validateToolToken(toolToken, tid, 0) {
			t.Fatalf("%s per-run toolchain token invalid", mode)
		}
		// End-to-end authorize/exec in scope, blocked out of scope.
		_, out := f.toolRequest(t, f.s.toolchainAuthorize, map[string]any{"task_id": tid, "tool": "httpx", "target": "https://" + f.host + "/login"}, toolToken)
		if out["allowed"] != true || out["proxy_required"] != true {
			t.Fatalf("%s in-scope authorize failed: %v", mode, out)
		}
		_, out = f.toolRequest(t, f.s.toolchainAuthorize, map[string]any{"task_id": tid, "tool": "httpx", "target": "https://evil.example/"}, toolToken)
		if out["allowed"] != false {
			t.Fatalf("%s out-of-scope authorize allowed: %v", mode, out)
		}
		status, out := f.toolRequest(t, f.s.toolchainExec, map[string]any{"task_id": tid, "tool": "httpx", "target": "https://" + f.host + "/login"}, toolToken)
		if status != http.StatusOK || out["ok"] != true {
			t.Fatalf("%s in-scope exec failed: %d %v", mode, status, out)
		}
		stdout, _ := out["stdout"].(string)
		if !strings.Contains(stdout, "-u https://"+f.host+"/login") || !strings.Contains(stdout, "[REDACTED]") {
			t.Fatalf("%s exec output wrong/redaction missing: %q", mode, stdout)
		}
		if status, _ := f.toolRequest(t, f.s.toolchainExec, map[string]any{"task_id": tid, "tool": "httpx", "target": "https://evil.example/"}, toolToken); status != http.StatusForbidden {
			t.Fatalf("%s out-of-scope exec status=%d want 403", mode, status)
		}
		// Proxy authorizer enforces scope + blocks out-of-scope redirects.
		ctx := context.Background()
		redirURL, _ := url.Parse("http://evil.example/steal")
		if dec, _ := f.s.authorizeEgressProxy(ctx, tid, redirURL, "GET", true); dec.Allowed {
			t.Fatalf("%s redirect to out-of-scope host allowed", mode)
		}
		if mode == db.EngagementModePentest {
			// Actual proxy request flow: in-scope 200, out-of-scope redirect 403.
			proxyURL, err := f.s.egressProxy.TaskProxyURL(tid)
			if err != nil {
				t.Fatal(err)
			}
			pu, _ := url.Parse(proxyURL)
			client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}}
			get := func(raw string) (int, string) {
				resp, err := client.Get(raw)
				if err != nil {
					t.Fatalf("%s proxy get %s: %v", mode, raw, err)
				}
				defer resp.Body.Close()
				b, _ := io.ReadAll(resp.Body)
				return resp.StatusCode, string(b)
			}
			if code, body := get("http://" + f.host + ":" + upPort + "/ok"); code != 200 || body != "pentest-proxy-ok" {
				t.Fatalf("pentest proxy allowed request = %d %q", code, body)
			}
			if code, body := get("http://" + f.host + ":" + upPort + "/redir-out"); code != http.StatusForbidden || !strings.Contains(strings.ToLower(body), "redirect") {
				t.Fatalf("pentest proxy out-of-scope redirect = %d %q", code, body)
			}
			if code, _ := get("http://evil.example:" + upPort + "/ok"); code != http.StatusForbidden {
				t.Fatalf("pentest proxy out-of-scope request = %d want 403", code)
			}
		}
		// Worker cleanup semantics: removing the 0600 token file + revoking the
		// token rejects it immediately.
		f.s.cleanupToolchainSecret(tokenFile)
		if _, err := os.Stat(tokenFile); !os.IsNotExist(err) {
			t.Fatalf("%s token file not removed on cleanup", mode)
		}
		if f.s.validateToolToken(toolToken, tid, 0) {
			t.Fatalf("%s revoked tool token still valid", mode)
		}
	}
	// No scope at all => fail closed (nil policy derived).
	noScope, err := f.m.CreateTaskWithOptions("p8 roe noscope", "goal", db.TaskCreateOptions{EngagementMode: db.EngagementModeRedteam})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(noScope.ID, DeleteTaskOptions{}) })
	nsID, _ := parseTaskID(noScope.ID)
	if data, err := f.pg.LoadTaskEgressPolicy(nsID); err != nil || data != nil {
		t.Fatalf("no-scope task must return nil policy (fail-closed): %+v err=%v", data, err)
	}
	nsTok, _ := f.s.toolTokenFor(nsID, 0)
	if _, out := f.toolRequest(t, f.s.toolchainAuthorize, map[string]any{"task_id": nsID, "tool": "httpx", "target": "https://" + f.host + "/"}, nsTok); out["allowed"] != false {
		t.Fatalf("no-scope redteam toolchain allowed: %v", out)
	}
	// Explicit ARTEX_API_URL override is honored by toolchainEnv for non-bounty.
	pID, _ := mkTask(db.EngagementModePentest)
	t.Setenv("ARTEX_API_URL", "http://127.0.0.1:9999/")
	env := f.s.toolchainEnv(pID, 0, db.EngagementModePentest)
	foundURL := false
	for _, kv := range env {
		if kv == "ARTEX_TOOL_API_URL=http://127.0.0.1:9999" {
			foundURL = true
		}
	}
	if !foundURL {
		t.Fatalf("ARTEX_API_URL override not applied: %v", env)
	}
}

func TestP8FeatureHookFilteringKillSwitchViaAgent(t *testing.T) {
	f := newP4Fixture(t)
	restore := p8SaveCapabilitySetting(t, f)
	t.Cleanup(restore)
	_, _ = f.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingCapabilityProfiles)
	f.s.applyCapabilityHooks()
	jwt, _ := signJWT(f.s.jwtKey)
	rec, _ := p8Do(t, f, http.MethodPut, "/api/capabilities", map[string]any{
		"profiles": map[string]any{"pentest": map[string]any{"features": map[string]any{"mcp_tools": false}}},
	}, jwt)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT: %d", rec.Code)
	}
	if agent.CapabilityFeatureEnabled(agent.CapFeatureMCPTools, db.EngagementModePentest) {
		t.Fatal("server feature hook did not filter pentest mcp_tools")
	}
	if !agent.CapabilityFeatureEnabled(agent.CapFeatureMCPTools, db.EngagementModeRedteam) {
		t.Fatal("redteam mcp_tools should remain enabled")
	}
	_ = f.pg.SetBool(settingEgressKillSwitch, true)
	t.Cleanup(func() { _ = f.pg.SetBool(settingEgressKillSwitch, false) })
	if agent.CapabilityFeatureEnabled(agent.CapFeatureWebSearch, db.EngagementModeRedteam) ||
		agent.CapabilityFeatureEnabled(agent.CapFeatureNonProxyTools, db.EngagementModePentest) {
		t.Fatal("agent feature hook did not apply kill switch")
	}
}

func TestP8SandboxGrantTTLWithLongTimeoutProfile(t *testing.T) {
	f := newP4Fixture(t)
	restore := p8SaveCapabilitySetting(t, f)
	t.Cleanup(restore)
	_ = f.pg.SetSetting(settingCapabilityProfiles, `{"bounty":{"limits":{"sandbox_max_timeout_sec":7200}}}`)
	f.s.applyCapabilityHooks()
	dir := testTempDir(t)
	grants := filepath.Join(dir, "grants")
	if err := os.MkdirAll(grants, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "runner.sock")
	f.s.sandboxDir = dir
	f.s.sandboxGrantsDir = grants
	f.s.sandboxSocket = socket
	f.s.sandboxClient = sandbox.NewClient(socket)
	captCh := startFakeSandboxRunner(t, socket, grants, f.s, f.host)
	ctx := agent.WithRunInfo(f.ctx, agent.RunInfo{TaskID: f.taskID, IntentID: 0, EngagementMode: db.EngagementModeBounty})
	_, err := f.s.sandboxExecHook(ctx, agent.SandboxExecRequest{
		Tool: "Bash", Command: "echo long", WorkingDir: "/app/data/tasks/1/i0", Timeout: 7200 * time.Second,
	})
	if err != nil {
		t.Fatalf("sandboxExecHook long timeout: %v", err)
	}
	cap := <-captCh
	if cap.req.TimeoutMS != 7200*1000 {
		t.Fatalf("runner timeout_ms=%d want 7200000", cap.req.TimeoutMS)
	}
	ttl := cap.grant.ExpiresAt - time.Now().Unix()
	if ttl < 7100 || ttl > 4*3600+120 {
		t.Fatalf("grant ttl=%ds not aligned with 7200s timeout/profile", ttl)
	}
	if cap.grant.ToolToken == "" {
		t.Fatal("missing tool token for long sandbox run")
	}
	if f.s.validateToolToken(cap.grant.ToolToken, f.taskID, 0) {
		t.Fatal("sandbox per-run tool token not revoked after hook returns")
	}
}

func TestP8RedteamRoEWindowNoTouchAndScopeRestriction(t *testing.T) {
	f := newP4Fixture(t)
	restore := p8SaveCapabilitySetting(t, f)
	t.Cleanup(restore)
	_, _ = f.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingCapabilityProfiles)
	f.s.applyCapabilityHooks()

	// Another company/asset and an unlinked asset under the attached company
	// must not enter task-derived scope.
	otherCo, _, err := f.pg.Companies().UpsertCompany("P8 Other Co "+strconv.FormatInt(time.Now().UnixNano(), 10), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.pg.Companies().DeleteCompanyWithAssets(otherCo, true) })
	if _, _, _, errs := f.pg.Companies().AddScope(otherCo, []string{"other.example"}, "p8 other"); len(errs) > 0 {
		t.Fatalf("other scope: %v", errs)
	}
	var otherAssetID int64
	if err := f.pg.QueryRow(`INSERT INTO assets(type, domain, root_domain, company_id, task_ids) VALUES('subdomain',$1,$1,$2,'{}') RETURNING id`,
		"other.example", otherCo).Scan(&otherAssetID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.pg.Exec(`DELETE FROM assets WHERE id=$1`, otherAssetID) })

	// Restricted task: only one explicit subdomain + a generic keyword (must not broaden).
	restricted, err := f.m.CreateTaskWithOptions("p8 restricted", "goal", db.TaskCreateOptions{EngagementMode: db.EngagementModeRedteam})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(restricted.ID, DeleteTaskOptions{}) })
	restID, _ := parseTaskID(restricted.ID)
	if _, err := f.pg.Assets().AddAgentScope(restID, "subdomain", "app."+f.host, "explicit", "manual"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Assets().AddAgentScope(restID, "keyword", f.host, "must not broaden", "manual"); err != nil {
		t.Fatal(err)
	}
	restData, err := f.pg.LoadTaskEgressPolicy(restID)
	if err != nil || restData == nil {
		t.Fatalf("restricted policy missing: %v %v", restData, err)
	}
	restPol := egress.BuildPolicy(restData, f.s.egressResolver)
	if err := restPol.CheckTargetScope("app."+f.host, "/", "", nil); err != nil {
		t.Fatalf("explicit task_scope subdomain denied: %v", err)
	}
	for _, host := range []string{f.host, "rogue." + f.host, "other.example"} {
		if err := restPol.CheckTargetScope(host, "/", "", nil); err == nil {
			t.Fatalf("restricted task scope broadened to %s: %+v", host, restData.Scope)
		}
	}

	rt, err := f.m.CreateTaskWithOptions("p8 redteam roe", "goal", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeRedteam, CompanyIDs: []int64{f.company},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(rt.ID, DeleteTaskOptions{}) })
	rtID, _ := parseTaskID(rt.ID)
	// Unlinked asset under the same company (created AFTER task creation) must
	// not join the task's derived scope.
	var rogueID int64
	if err := f.pg.QueryRow(`INSERT INTO assets(type, domain, root_domain, company_id, task_ids) VALUES('subdomain',$1,$1,$2,'{}') RETURNING id`,
		"rogue.unlisted.example", f.company).Scan(&rogueID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.pg.Exec(`DELETE FROM assets WHERE id=$1`, rogueID) })
	plan, err := f.pg.EnsureRedTeamPlan(rtID)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	plan.RoE.NoTouch = []string{"203.0.113.9", "blocked." + f.host, "https://allowed." + f.host + "/secret"}
	plan.RoE.WindowStart = now.Add(time.Hour).Format(time.RFC3339)
	plan.RoE.WindowEnd = now.Add(2 * time.Hour).Format(time.RFC3339)
	plan.RoE.Timezone = "UTC"
	if err := f.pg.SaveRedTeamPlan(plan); err != nil {
		t.Fatal(err)
	}
	// Fake resolver entries for no-touch host tests.
	f.s.egressResolver = fakeEgressResolver{
		f.host:                     {net.ParseIP("127.0.0.1")},
		"blocked." + f.host:        {net.ParseIP("203.0.113.50")},
		"allowed." + f.host:        {net.ParseIP("203.0.113.51")},
		"excluded." + f.host:       {net.ParseIP("203.0.113.52")},
		"rogue." + f.host:          {net.ParseIP("203.0.113.53")},
		"other.example":            {net.ParseIP("203.0.113.54")},
		"api.allowed.example":      {net.ParseIP("198.51.100.10")},
		"excluded.allowed.example": {net.ParseIP("198.51.100.11")},
		"evil.example":             {net.ParseIP("203.0.113.99")},
	}
	data, err := f.pg.LoadTaskEgressPolicy(rtID)
	if err != nil || data == nil {
		t.Fatalf("redteam roe policy missing: %v %v", data, err)
	}
	if len(data.Policy.Exclusions) != 3 || data.Policy.Window.StartAt == "" || data.Policy.Window.EndAt == "" {
		t.Fatalf("redteam roe not mapped into policy: %+v", data.Policy)
	}
	pol := egress.BuildPolicy(data, f.s.egressResolver)
	if err := pol.CheckTargetScope("203.0.113.50", "/", "", nil); err != nil {
		t.Fatalf("in-scope IP denied: %v", err)
	}
	for _, blocked := range []struct{ host, path, raw string }{
		{"203.0.113.9", "/", ""},
		{"blocked." + f.host, "/", ""},
		{"blocked." + f.host, "/public", "https://blocked." + f.host + "/public"},
		{"allowed." + f.host, "/secret/data", "https://allowed." + f.host + "/secret/data"},
		{"allowed." + f.host, "/public", "https://allowed." + f.host + "/public"},
		{"allowed." + f.host, "/", "https://allowed." + f.host + "." + "/"},
	} {
		if err := pol.CheckTargetScope(blocked.host, blocked.path, blocked.raw, nil); err == nil {
			t.Fatalf("no_touch target %s %s allowed by policy", blocked.host, blocked.path)
		}
	}

	token, err := f.s.toolTokenFor(rtID, 0)
	if err != nil {
		t.Fatal(err)
	}
	ctxRT := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: rtID, EngagementMode: db.EngagementModeRedteam})
	fetch := func(raw string) json.RawMessage {
		b, _ := json.Marshal(map[string]string{"url": raw})
		return b
	}
	mustURL := func(raw string) *url.URL {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	// Outside window: egress guard, proxy authorizer and toolchain are blocked.
	if ok, reason, _ := f.s.checkEgress(ctxRT, "WebFetch", fetch("http://203.0.113.50/")); ok || !strings.Contains(strings.ToLower(reason), "window") {
		t.Fatalf("outside window egress allowed: ok=%v reason=%q", ok, reason)
	}
	if dec, _ := f.s.authorizeEgressProxy(ctxRT, rtID, mustURL("http://203.0.113.50/"), "GET", false); dec.Allowed || !strings.Contains(strings.ToLower(dec.Reason), "window") {
		t.Fatalf("outside window proxy allowed: %+v", dec)
	}
	if _, out := f.toolRequest(t, f.s.toolchainAuthorize, map[string]any{"task_id": rtID, "tool": "httpx", "target": "http://203.0.113.50/"}, token); out["allowed"] != false {
		t.Fatalf("outside window toolchain authorize allowed: %v", out)
	}
	if status, _ := f.toolRequest(t, f.s.toolchainExec, map[string]any{"task_id": rtID, "tool": "httpx", "target": "http://203.0.113.50/"}, token); status != http.StatusForbidden {
		t.Fatalf("outside window toolchain exec status=%d want 403", status)
	}
	// Technique API blocks a no_touch target.
	jwt, _ := signJWT(f.s.jwtKey)
	rec, _ := p8Do(t, f, http.MethodPost, "/api/tasks/"+strconv.FormatInt(rtID, 10)+"/redteam/techniques", map[string]any{
		"technique_id": "T1595", "target": "203.0.113.9",
	}, jwt)
	if rec.Code != http.StatusBadRequest || !strings.Contains(strings.ToLower(rec.Body.String()), "no-touch") {
		t.Fatalf("technique no_touch block failed: %d %s", rec.Code, rec.Body.String())
	}

	// Inside relative window: allowed targets pass; no_touch blocks everywhere.
	plan.RoE.WindowStart = now.Add(-time.Hour).Format(time.RFC3339)
	plan.RoE.WindowEnd = now.Add(time.Hour).Format(time.RFC3339)
	if err := f.pg.SaveRedTeamPlan(plan); err != nil {
		t.Fatal(err)
	}
	if ok, reason, rel := f.s.checkEgress(ctxRT, "WebFetch", fetch("http://203.0.113.50/")); !ok {
		t.Fatalf("inside window egress denied: %s", reason)
	} else if rel != nil {
		rel()
	}
	if dec, _ := f.s.authorizeEgressProxy(ctxRT, rtID, mustURL("http://203.0.113.50/"), "GET", false); !dec.Allowed || dec.PinnedIP == nil {
		t.Fatalf("inside window proxy denied: %+v", dec)
	}
	if _, out := f.toolRequest(t, f.s.toolchainAuthorize, map[string]any{"task_id": rtID, "tool": "httpx", "target": "http://203.0.113.50/"}, token); out["allowed"] != true {
		t.Fatalf("inside window in-scope toolchain denied: %v", out)
	}
	for _, raw := range []string{
		"http://203.0.113.9/",
		"http://blocked." + f.host + "/",
		"https://allowed." + f.host + "/secret/x",
		"https://allowed." + f.host + "/public",
		"http://blocked." + f.host + "./",
	} {
		if ok, _, _ := f.s.checkEgress(ctxRT, "WebFetch", fetch(raw)); ok {
			t.Fatalf("no_touch target %s allowed by checkEgress", raw)
		}
		if dec, _ := f.s.authorizeEgressProxy(ctxRT, rtID, mustURL(raw), "GET", false); dec.Allowed {
			t.Fatalf("no_touch target %s allowed by proxy", raw)
		}
		if _, out := f.toolRequest(t, f.s.toolchainAuthorize, map[string]any{"task_id": rtID, "tool": "httpx", "target": raw}, token); out["allowed"] != false {
			t.Fatalf("no_touch target %s allowed by toolchain: %v", raw, out)
		}
	}
	// Scope restriction: unlinked asset / other company stays out of derived policy.
	for _, host := range []string{"rogue.unlisted.example", "other.example"} {
		if err := pol.CheckTargetScope(host, "/", "", nil); err == nil {
			t.Fatalf("derived redteam scope included unlinked host %s: %+v", host, data.Scope)
		}
	}
	// Unmappable no_touch rule fails closed at policy load (no silent weakening).
	plan.RoE.NoTouch = append(plan.RoE.NoTouch, "://unmappable")
	if err := f.pg.SaveRedTeamPlan(plan); err != nil {
		t.Fatal(err)
	}
	if bad, err := f.pg.LoadTaskEgressPolicy(rtID); err == nil {
		t.Fatalf("unmappable no_touch rule did not fail closed: %+v", bad)
	}
}
