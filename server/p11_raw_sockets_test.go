package server

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func TestP11RawSocketsExplicitOptInAndScopeAllowlist(t *testing.T) {
	f := newP4Fixture(t)
	restore := p8SaveCapabilitySetting(t, f)
	t.Cleanup(restore)
	_, _ = f.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingCapabilityProfiles)
	f.s.applyCapabilityHooks()
	jwt, _ := signJWT(f.s.jwtKey)

	// Default: raw sockets are explicit opt-in (off) for pentest/redteam and
	// never available in bounty proxy-only mode.
	for _, mode := range []string{db.EngagementModePentest, db.EngagementModeRedteam, db.EngagementModeBounty} {
		if f.s.capabilityFeatureEnabled(CapFeatureRawSockets, mode) {
			t.Fatalf("raw_sockets must default off in %s", mode)
		}
	}
	if _, origin := f.s.capabilityFeatureValue(CapFeatureRawSockets, db.EngagementModePentest); origin != "explicit_roes_opt_in" {
		t.Fatalf("raw default origin=%q", origin)
	}
	// Bounty raw opt-in is rejected; pentest/redteam explicit opt-in succeeds.
	if rec, _ := p8Do(t, f, http.MethodPut, "/api/capabilities", map[string]any{
		"profiles": map[string]any{"bounty": map[string]any{"features": map[string]any{"raw_sockets": true}}},
	}, jwt); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "raw sockets") {
		t.Fatalf("bounty raw_sockets opt-in should 400: %d %s", rec.Code, rec.Body.String())
	}
	if rec, _ := p8Do(t, f, http.MethodPut, "/api/capabilities", map[string]any{
		"profiles": map[string]any{"pentest": map[string]any{"features": map[string]any{"raw_sockets": true}}},
	}, jwt); rec.Code != http.StatusOK {
		t.Fatalf("pentest raw_sockets opt-in failed: %d %s", rec.Code, rec.Body.String())
	}
	if !f.s.capabilityFeatureEnabled(CapFeatureRawSockets, db.EngagementModePentest) || f.s.capabilityFeatureEnabled(CapFeatureRawSockets, db.EngagementModeRedteam) {
		t.Fatal("raw_sockets opt-in leaked to another mode")
	}
	// Sandbox-supported exclusions must remain resolvable/subtractable; map the
	// fixture policy exclusion host so raw allowlist derivation succeeds.
	f.s.egressResolver = fakeEgressResolver{
		f.host:               {net.ParseIP("127.0.0.1")},
		"excluded." + f.host: {net.ParseIP("192.0.2.9")},
		"app." + f.host:      {net.ParseIP("127.0.0.1")},
	}

	// Create a pentest task with company scope, wire a fake runner and verify
	// the hook passes the derived CIDRs in the ExecRequest.
	task, err := f.m.CreateTaskWithOptions("p11 raw pentest", "authorized scope", db.TaskCreateOptions{
		EngagementMode: db.EngagementModePentest, CompanyIDs: []int64{f.company},
	})
	if err != nil {
		t.Fatalf("create pentest task: %v", err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	ptID, _ := parseTaskID(task.ID)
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
	capt := startFakeSandboxRunner(t, socket, grants, f.s, f.host)
	ctx := agent.WithRunInfo(f.ctx, agent.RunInfo{TaskID: ptID, IntentID: 0, EngagementMode: db.EngagementModePentest})
	res, err := f.s.sandboxExecHook(ctx, agent.SandboxExecRequest{Command: "id", WorkingDir: "/app/data/tasks/1/i0", Timeout: 10 * time.Second})
	if err != nil || res.Output != "runner-ok" {
		t.Fatalf("raw enabled sandbox hook: res=%+v err=%v", res, err)
	}
	cap := <-capt
	if len(cap.req.DirectCIDRs) == 0 {
		t.Fatal("raw_sockets enabled did not pass DirectCIDRs to sandbox")
	}
	joinedCIDRs := strings.Join(cap.req.DirectCIDRs, ",")
	if !strings.Contains(joinedCIDRs, "127.0.0.1/32") {
		t.Fatalf("resolved scope host IP missing from raw CIDRs: %v", cap.req.DirectCIDRs)
	}
	if strings.Contains(joinedCIDRs, "192.0.2.9") {
		t.Fatalf("excluded host IP leaked into raw CIDRs: %v", cap.req.DirectCIDRs)
	}
	// Raw token request body never carries credentials.
	if strings.Contains(cap.rawBody, cap.grant.ProxyToken) || strings.Contains(cap.rawBody, cap.grant.ToolToken) && cap.grant.ToolToken != "" {
		t.Fatal("raw hook leaked credentials into sandbox RPC body")
	}
}

func TestP11RawSocketsEffectiveValueUnderKillSwitch(t *testing.T) {
	f := newP4Fixture(t)
	restore := p8SaveCapabilitySetting(t, f)
	t.Cleanup(restore)
	_, _ = f.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingCapabilityProfiles)
	f.s.applyCapabilityHooks()
	jwt, _ := signJWT(f.s.jwtKey)
	if rec, _ := p8Do(t, f, http.MethodPut, "/api/capabilities", map[string]any{
		"profiles": map[string]any{"pentest": map[string]any{"features": map[string]any{"raw_sockets": true}}},
	}, jwt); rec.Code != http.StatusOK {
		t.Fatalf("enable raw: %d", rec.Code)
	}
	if !f.s.capabilityFeatureEnabled(CapFeatureRawSockets, db.EngagementModePentest) {
		t.Fatal("raw_sockets override not effective")
	}
	_ = f.pg.SetBool(settingEgressKillSwitch, true)
	t.Cleanup(func() { _ = f.pg.SetBool(settingEgressKillSwitch, false) })
	val, origin := f.s.capabilityFeatureValue(CapFeatureRawSockets, db.EngagementModePentest)
	if val || origin != "kill_switch" {
		t.Fatalf("raw_sockets under kill switch: val=%v origin=%q", val, origin)
	}
}

func TestP11ClampRawSocketTimeout(t *testing.T) {
	now := time.Date(2026, 12, 26, 20, 0, 0, 0, time.UTC)
	if got, err := clampRawSocketTimeout(30*time.Second, "", now); err != nil || got != 30*time.Second {
		t.Fatalf("empty end: %v %v", got, err)
	}
	if got, err := clampRawSocketTimeout(30*time.Second, now.Add(time.Minute).Format(time.RFC3339), now); err != nil || got != 30*time.Second {
		t.Fatalf("window longer than timeout: %v %v", got, err)
	}
	if got, err := clampRawSocketTimeout(30*time.Second, now.Add(10*time.Second).Format(time.RFC3339), now); err != nil || got != 10*time.Second {
		t.Fatalf("window shorter than timeout: %v %v", got, err)
	}
	for _, end := range []string{
		now.Add(-time.Second).Format(time.RFC3339),
		now.Add(500 * time.Millisecond).Format(time.RFC3339),
		"not-a-time",
	} {
		if _, err := clampRawSocketTimeout(30*time.Second, end, now); err == nil {
			t.Fatalf("window end %q should fail closed", end)
		}
	}
}
