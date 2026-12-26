package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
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
					"campaign_worker_context_bytes": 28000,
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
	// for the selected mode only (pentest off, redteam still default on).
	for _, feat := range []string{"web_search", "mcp_tools", "non_proxy_tools", "interactive_shell", "background_tasks"} {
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
	// Global knobs use the max across all mode profiles, so pentest/redteam
	// overrides take effect at runtime instead of being ignored.
	if agent.CampaignPlannerContextMaxBytes != 50000 || agent.CampaignWorkerContextMaxBytes != 28000 {
		t.Fatalf("campaign context global max not applied: %d/%d", agent.CampaignPlannerContextMaxBytes, agent.CampaignWorkerContextMaxBytes)
	}
	if agent.ConfinedFileLimit() != 128<<20 || agent.SandboxMaxTimeout() != 3600*time.Second {
		t.Fatalf("file/sandbox global max not applied: %d/%v", agent.ConfinedFileLimit(), agent.SandboxMaxTimeout())
	}
	if evidence.MaxAutoBindPerFinding != 60 || evidence.AutoBindPrefilterLimit != 25000 {
		t.Fatalf("auto-bind global max not applied: %d/%d", evidence.MaxAutoBindPerFinding, evidence.AutoBindPrefilterLimit)
	}
	// Web-search/background helpers respect the override.
	if !agent.BackgroundTasksDisabled(db.EngagementModePentest) || agent.BackgroundTasksDisabled(db.EngagementModeRedteam) {
		t.Fatal("background_tasks disabled helper wrong for override mode")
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
	binDir := t.TempDir()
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
		// Env provides a token + loopback API URL for non-sandboxed runs.
		env := f.s.toolchainEnv(tid, 0, mode)
		var toolToken, apiURL string
		for _, kv := range env {
			if strings.HasPrefix(kv, "ARTEX_TOOL_TOKEN=") {
				toolToken = strings.TrimPrefix(kv, "ARTEX_TOOL_TOKEN=")
			}
			if strings.HasPrefix(kv, "ARTEX_TOOL_API_URL=") {
				apiURL = strings.TrimPrefix(kv, "ARTEX_TOOL_API_URL=")
			}
		}
		if toolToken == "" || apiURL != "http://127.0.0.1:8787" {
			t.Fatalf("%s toolchainEnv missing token/api url: %v", mode, env)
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
		// Worker cleanup revocation semantics: revoking the token rejects it.
		f.s.revokeToolToken(toolToken, time.Now().Add(time.Hour))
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
	dir := t.TempDir()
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
