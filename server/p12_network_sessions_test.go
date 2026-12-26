package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

type p12FakeRunner struct {
	t          *testing.T
	mu         sync.Mutex
	starts     []sandbox.SessionStartRequest
	grants     []map[string]any
	grantModes []os.FileMode
	canceled   []string
	live       map[string]string // sessionID -> runID
	nextID     int
	emergency  int
	resumed    int
	failCancel bool
	grantsDir  string
	sockPath   string
	srv        *http.Server
	ln         net.Listener
}

func startP12FakeRunner(t *testing.T, grantsDir string) *p12FakeRunner {
	t.Helper()
	sock := filepath.Join(testTempDir(t), "runner.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	fr := &p12FakeRunner{t: t, live: map[string]string{}, grantsDir: grantsDir, ln: ln, sockPath: sock}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/session/start", func(w http.ResponseWriter, r *http.Request) {
		var req sandbox.SessionStartRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", 400)
			return
		}
		gp := filepath.Join(fr.grantsDir, req.RunID+".json")
		info, err := os.Lstat(gp)
		if err != nil {
			http.Error(w, "missing grant", 403)
			return
		}
		raw, _ := os.ReadFile(gp)
		var g map[string]any
		_ = json.Unmarshal(raw, &g)
		_ = os.Remove(gp)
		fr.mu.Lock()
		fr.starts = append(fr.starts, req)
		fr.grants = append(fr.grants, g)
		fr.grantModes = append(fr.grantModes, info.Mode().Perm())
		fr.nextID++
		id := fmt.Sprintf("%032x", fr.nextID)
		fr.live[id] = req.RunID
		fr.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(sandbox.SessionStartResponse{SessionID: id})
	})
	mux.HandleFunc("POST /v1/session/cancel", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		fr.mu.Lock()
		fail := fr.failCancel
		if !fail {
			fr.canceled = append(fr.canceled, id)
			delete(fr.live, id)
		}
		fr.mu.Unlock()
		if fail {
			http.Error(w, "runner unavailable", 500)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	mux.HandleFunc("GET /v1/sessions", func(w http.ResponseWriter, _ *http.Request) {
		fr.mu.Lock()
		out := sandbox.SessionListResponse{Sessions: []sandbox.SessionInfo{}}
		for id, runID := range fr.live {
			out.Sessions = append(out.Sessions, sandbox.SessionInfo{ID: id, RunID: runID, Status: "pending"})
		}
		fr.mu.Unlock()
		_ = json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("POST /v1/emergency-stop", func(w http.ResponseWriter, _ *http.Request) {
		fr.mu.Lock()
		fr.emergency++
		fr.live = map[string]string{}
		fr.mu.Unlock()
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	mux.HandleFunc("POST /v1/resume", func(w http.ResponseWriter, _ *http.Request) {
		fr.mu.Lock()
		fr.resumed++
		fr.mu.Unlock()
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	fr.srv = &http.Server{Handler: mux}
	go func() { _ = fr.srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = fr.srv.Close()
		_ = ln.Close()
	})
	return fr
}

func (fr *p12FakeRunner) snapshot() (starts []sandbox.SessionStartRequest, grants []map[string]any, modes []os.FileMode, canceled []string) {
	fr.mu.Lock()
	defer fr.mu.Unlock()
	starts = append(starts, fr.starts...)
	grants = append(grants, fr.grants...)
	modes = append(modes, fr.grantModes...)
	canceled = append(canceled, fr.canceled...)
	return
}

func p12EnableNetworkSessions(t *testing.T, f *p4Fixture, mode string, rawSockets bool) {
	t.Helper()
	restore := p8SaveCapabilitySetting(t, f)
	t.Cleanup(restore)
	ov := f.s.loadCapabilityOverrides()
	p := ov[mode]
	if p.Features == nil {
		p.Features = map[string]*bool{}
	}
	yes, yesRaw := true, rawSockets
	p.Features[CapFeatureNetworkSessions] = &yes
	p.Features[CapFeatureRawSockets] = &yesRaw
	ov[mode] = p
	if err := f.s.saveCapabilityOverrides(ov); err != nil {
		t.Fatal(err)
	}
	f.s.applyCapabilityHooks()
}

func newP12NetworkFixture(t *testing.T) (*p4Fixture, *p12FakeRunner, *db.Task) {
	t.Helper()
	f := newP4Fixture(t)
	task, err := f.pg.CreateTaskWithOptions("p12 network", "goal", db.TaskCreateOptions{
		EngagementMode: db.EngagementModePentest, CompanyIDs: []int64{f.company},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(strconv.FormatInt(task.ID, 10), DeleteTaskOptions{}) })
	grantsDir := testTempDir(t)
	fr := startP12FakeRunner(t, grantsDir)
	f.s.sandboxDir = filepath.Dir(fr.sockPath)
	f.s.sandboxSocket = fr.sockPath
	f.s.sandboxGrantsDir = grantsDir
	f.s.sandboxClient = sandbox.NewClient(fr.sockPath)
	p12EnableNetworkSessions(t, f, db.EngagementModePentest, true)
	return f, fr, task
}

func p12NetworkStart(t *testing.T, f *p4Fixture, taskID int64, body map[string]any) (int, map[string]any) {
	t.Helper()
	req := p4JSONRequest(t, http.MethodPost, "/api/tasks/"+strconv.FormatInt(taskID, 10)+"/network-sessions", body)
	req.SetPathValue("id", strconv.FormatInt(taskID, 10))
	rec := httptest.NewRecorder()
	f.s.startNetworkSessionHandler(rec, req)
	return rec.Code, p12DecodeRec(t, rec)
}

func p12NetworkStop(t *testing.T, f *p4Fixture, taskID, sid int64) (int, map[string]any) {
	t.Helper()
	req := p4JSONRequest(t, http.MethodPost, "/api/tasks/"+strconv.FormatInt(taskID, 10)+"/network-sessions/"+strconv.FormatInt(sid, 10)+"/stop", nil)
	req.SetPathValue("id", strconv.FormatInt(taskID, 10))
	req.SetPathValue("sid", strconv.FormatInt(sid, 10))
	rec := httptest.NewRecorder()
	f.s.stopNetworkSessionHandler(rec, req)
	return rec.Code, p12DecodeRec(t, rec)
}

func p12NetworkList(t *testing.T, f *p4Fixture, taskID int64) (int, map[string]any) {
	t.Helper()
	req := p4JSONRequest(t, http.MethodGet, "/api/tasks/"+strconv.FormatInt(taskID, 10)+"/network-sessions", nil)
	req.SetPathValue("id", strconv.FormatInt(taskID, 10))
	rec := httptest.NewRecorder()
	f.s.listNetworkSessionsHandler(rec, req)
	return rec.Code, p12DecodeRec(t, rec)
}

func TestP12NetworkSessionsLifecycleArgvScopeAndRedteamGraph(t *testing.T) {
	f, fr, task := newP12NetworkFixture(t)

	// Port forward via socat with automatic local port.
	status, row := p12NetworkStart(t, f, task.ID, map[string]any{
		"kind": "port_forward", "tool": "socat", "target_host": f.host,
		"target_port": 8080, "local_port": 0, "ttl_sec": 120,
	})
	if status != http.StatusCreated {
		t.Fatalf("start port_forward status=%d resp=%v", status, row)
	}
	if row["status"] != "active" || row["runner_session_id"] == "" {
		t.Fatalf("unexpected row: %v", row)
	}
	localPort := int(row["local_port"].(float64))
	if localPort < 20000 || localPort > 60000 {
		t.Fatalf("auto local port=%d", localPort)
	}
	rowID := int64(row["id"].(float64))
	starts, grants, modes, _ := fr.snapshot()
	if len(starts) != 1 || len(grants) != 1 || len(modes) != 1 {
		t.Fatalf("runner starts=%d grants=%d", len(starts), len(grants))
	}
	wantCmd := []string{
		"/usr/bin/socat",
		fmt.Sprintf("TCP-LISTEN:%d,bind=127.0.0.1,reuseaddr,fork", localPort),
		"TCP:" + net.JoinHostPort(f.host, "8080"),
	}
	if strings.Join(starts[0].Command, "\x00") != strings.Join(wantCmd, "\x00") {
		t.Fatalf("command=%v want=%v", starts[0].Command, wantCmd)
	}
	if len(starts[0].DirectCIDRs) == 0 {
		t.Fatal("expected scope-derived DirectCIDRs")
	}
	if modes[0] != 0o600 {
		t.Fatalf("grant mode=%o", modes[0])
	}
	if _, ok := grants[0]["proxy_token"]; !ok {
		t.Fatalf("grant missing proxy token: %v", grants[0])
	}
	// Grant file was consumed/removed by the fake runner (and by the server).
	entries, _ := os.ReadDir(f.s.sandboxGrantsDir)
	if len(entries) != 0 {
		t.Fatalf("grant files left behind: %v", entries)
	}

	// Port conflict rejected.
	if st, _ := p12NetworkStart(t, f, task.ID, map[string]any{
		"kind": "port_forward", "tool": "pivot", "target_host": f.host,
		"target_port": 443, "local_port": localPort,
	}); st != http.StatusConflict {
		t.Fatalf("duplicate local port status=%d want 409", st)
	}

	// SOCKS + explicit port; reverse shell via socat; listener rejected target.
	if st, socks := p12NetworkStart(t, f, task.ID, map[string]any{
		"kind": "socks", "tool": "pivot", "local_port": 24567, "ttl_sec": 60,
	}); st != http.StatusCreated {
		t.Fatalf("socks start status=%d resp=%v", st, socks)
	}
	if st, rs := p12NetworkStart(t, f, task.ID, map[string]any{
		"kind": "reverse_shell", "tool": "socat", "target_host": f.host,
		"target_port": 4444, "ttl_sec": 60,
	}); st != http.StatusCreated {
		t.Fatalf("reverse_shell start status=%d resp=%v", st, rs)
	}
	starts, _, _, _ = fr.snapshot()
	if got := starts[1].Command; len(got) != 4 || got[0] != "/usr/local/bin/artex-pivot" || got[1] != "socks" || got[3] != "127.0.0.1:24567" {
		t.Fatalf("socks argv=%v", got)
	}
	if got := starts[2].Command; len(got) != 3 || got[0] != "/usr/bin/socat" || got[2] != "EXEC:/bin/sh,stderr" {
		t.Fatalf("reverse shell argv=%v", got)
	}

	// Negative validations.
	negCases := []struct {
		name string
		body map[string]any
		want int
	}{
		{"out-of-scope", map[string]any{"kind": "port_forward", "tool": "pivot", "target_host": "evil.example", "target_port": 80}, http.StatusForbidden},
		{"low-port", map[string]any{"kind": "listener", "tool": "pivot", "local_port": 80}, http.StatusBadRequest},
		{"ttl-too-low", map[string]any{"kind": "listener", "tool": "pivot", "local_port": 25000, "ttl_sec": 10}, http.StatusBadRequest},
		{"socks-target-rejected", map[string]any{"kind": "socks", "tool": "pivot", "target_host": f.host, "target_port": 80, "local_port": 25001}, http.StatusBadRequest},
		{"bad-kind", map[string]any{"kind": "bogus", "tool": "pivot"}, http.StatusBadRequest},
		{"revshell-local-port", map[string]any{"kind": "reverse_shell", "tool": "pivot", "target_host": f.host, "target_port": 4444, "local_port": 25002}, http.StatusBadRequest},
	}
	for _, tc := range negCases {
		if st, resp := p12NetworkStart(t, f, task.ID, tc.body); st != tc.want {
			t.Fatalf("%s status=%d want=%d resp=%v", tc.name, st, tc.want, resp)
		}
	}
	// Bounty task is always denied.
	if st, _ := p12NetworkStart(t, f, f.taskID, map[string]any{
		"kind": "listener", "tool": "pivot", "local_port": 25003,
	}); st != http.StatusForbidden {
		t.Fatalf("bounty network session status=%d want 403", st)
	}
	// raw_sockets disabled denies (explicit opt-in requirement).
	ov := f.s.loadCapabilityOverrides()
	p := ov[db.EngagementModePentest]
	no := false
	p.Features[CapFeatureRawSockets] = &no
	ov[db.EngagementModePentest] = p
	if err := f.s.saveCapabilityOverrides(ov); err != nil {
		t.Fatal(err)
	}
	f.s.applyCapabilityHooks()
	if st, resp := p12NetworkStart(t, f, task.ID, map[string]any{
		"kind": "listener", "tool": "pivot", "local_port": 25004,
	}); st != http.StatusForbidden || !strings.Contains(fmt.Sprint(resp), "raw_sockets") {
		t.Fatalf("raw_sockets disabled status=%d resp=%v", st, resp)
	}
	// Restore raw_sockets true for stop/cleanup below.
	yes := true
	ov = f.s.loadCapabilityOverrides()
	p = ov[db.EngagementModePentest]
	p.Features[CapFeatureRawSockets] = &yes
	ov[db.EngagementModePentest] = p
	_ = f.s.saveCapabilityOverrides(ov)
	f.s.applyCapabilityHooks()

	// TTL clamped to max 3600s.
	stLong, longRow := p12NetworkStart(t, f, task.ID, map[string]any{
		"kind": "listener", "tool": "pivot", "local_port": 25005, "ttl_sec": 99999,
	})
	if stLong != http.StatusCreated {
		t.Fatalf("long ttl start status=%d resp=%v", stLong, longRow)
	}
	exp, _ := time.Parse(time.RFC3339, fmt.Sprint(longRow["expires_at"]))
	if rem := time.Until(exp); rem > 3605*time.Second || rem < 3500*time.Second {
		t.Fatalf("ttl not clamped to 3600s: expires_at=%v rem=%v", longRow["expires_at"], rem)
	}

	// Stop port_forward: a runner cancel failure must not mark the session
	// closed/cleanup verified; retry succeeds.
	fr.mu.Lock()
	fr.failCancel = true
	fr.mu.Unlock()
	if stFail, respFail := p12NetworkStop(t, f, task.ID, rowID); stFail != http.StatusBadGateway {
		t.Fatalf("stop with runner cancel failure status=%d resp=%v want 502", stFail, respFail)
	}
	still, _ := f.pg.GetNetworkSessionByID(rowID)
	if still == nil || still.Status == "closed" {
		t.Fatalf("session marked closed despite runner cancel failure: %+v", still)
	}
	fr.mu.Lock()
	fr.failCancel = false
	fr.mu.Unlock()
	st, stopped := p12NetworkStop(t, f, task.ID, rowID)
	if st != http.StatusOK || stopped["status"] != "closed" {
		t.Fatalf("stop status=%d resp=%v", st, stopped)
	}
	_, _, _, canceled := fr.snapshot()
	if len(canceled) == 0 {
		t.Fatal("runner session not canceled on stop")
	}
	if st2, again := p12NetworkStop(t, f, task.ID, rowID); st2 != http.StatusOK || again["status"] != "closed" {
		t.Fatalf("idempotent stop status=%d resp=%v", st2, again)
	}

	// Redteam task creates pivot node + cleanup item pending; stop verifies cleanup.
	rt, err := f.pg.CreateTaskWithOptions("p12 rt net", "goal", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeRedteam, CompanyIDs: []int64{f.company},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(strconv.FormatInt(rt.ID, 10), DeleteTaskOptions{}) })
	p12EnableNetworkSessions(t, f, db.EngagementModeRedteam, true)
	st, rtRow := p12NetworkStart(t, f, rt.ID, map[string]any{
		"kind": "port_forward", "tool": "pivot", "target_host": f.host,
		"target_port": 8443, "local_port": 25010, "ttl_sec": 300,
	})
	if st != http.StatusCreated {
		t.Fatalf("redteam start status=%d resp=%v", st, rtRow)
	}
	rtRowID := int64(rtRow["id"].(float64))
	if rtRow["graph_node_id"] == nil || rtRow["cleanup_id"] == nil {
		t.Fatalf("redteam session missing graph/cleanup links: %v", rtRow)
	}
	nodes, err := f.pg.ListRedTeamNodes(rt.ID)
	if err != nil || len(nodes) == 0 {
		t.Fatalf("redteam graph nodes=%v err=%v", nodes, err)
	}
	foundPivot := false
	for _, n := range nodes {
		if n.Kind == "pivot" && strings.Contains(n.Label, fmt.Sprintf("network session #%d", rtRowID)) {
			foundPivot = true
		}
	}
	if !foundPivot {
		t.Fatalf("pivot graph node missing: %+v", nodes)
	}
	cleanup, _ := f.pg.ListRedTeamCleanup(rt.ID)
	if len(cleanup) == 0 || cleanup[0].Status != "pending" {
		t.Fatalf("cleanup not pending: %+v", cleanup)
	}
	cleanupID := cleanup[0].ID
	st, rtStopped := p12NetworkStop(t, f, rt.ID, rtRowID)
	if st != http.StatusOK || rtStopped["status"] != "closed" {
		t.Fatalf("redteam stop status=%d resp=%v", st, rtStopped)
	}
	item, _ := f.pg.GetRedTeamCleanupItem(rt.ID, cleanupID)
	if item == nil || item.Status != "verified" {
		t.Fatalf("cleanup not verified after stop: %+v", item)
	}
	// Audit entries recorded for both start and stop.
	audit, err := f.pg.ListNetworkSessionAudit(rt.ID, rtRowID, 20)
	if err != nil || len(audit) < 2 {
		t.Fatalf("audit entries=%v err=%v", audit, err)
	}
	seenStart, seenStop := false, false
	for _, a := range audit {
		if a.Action == "start" {
			seenStart = true
		}
		if a.Action == "stop" {
			seenStop = true
		}
	}
	if !seenStart || !seenStop {
		t.Fatalf("audit missing start/stop: %+v", audit)
	}
}

func TestP12NetworkSessionsExpiryReconcileKillSwitchAndAgentHooks(t *testing.T) {
	f, fr, task := newP12NetworkFixture(t)
	// Start one session for expiry test and one for runner-death reconciliation.
	_, r1 := p12NetworkStart(t, f, task.ID, map[string]any{
		"kind": "listener", "tool": "pivot", "local_port": 25100, "ttl_sec": 120,
	})
	if r1["status"] != "active" {
		t.Fatalf("start r1 failed: %v", r1)
	}
	id1 := int64(r1["id"].(float64))
	if _, err := f.pg.Exec(`UPDATE network_sessions SET expires_at=now()-interval '1 minute' WHERE id=$1`, id1); err != nil {
		t.Fatal(err)
	}
	st, list := p12NetworkList(t, f, task.ID)
	if st != http.StatusOK {
		t.Fatalf("list status=%d resp=%v", st, list)
	}
	row1, _ := f.pg.GetNetworkSessionByID(id1)
	if row1 == nil || row1.Status != "expired" {
		t.Fatalf("expired session not reconciled: %+v", row1)
	}

	_, r2 := p12NetworkStart(t, f, task.ID, map[string]any{
		"kind": "listener", "tool": "pivot", "local_port": 25101, "ttl_sec": 120,
	})
	id2 := int64(r2["id"].(float64))
	sid2 := fmt.Sprint(r2["runner_session_id"])
	fr.mu.Lock()
	delete(fr.live, sid2)
	fr.mu.Unlock()
	if st, _ := p12NetworkList(t, f, task.ID); st != http.StatusOK {
		t.Fatalf("list reconcile status=%d", st)
	}
	row2, _ := f.pg.GetNetworkSessionByID(id2)
	if row2 == nil || row2.Status != "closed" {
		t.Fatalf("dead runner session not reconciled: %+v", row2)
	}

	// Kill switch closes active sessions and cancels runner; resume clears.
	_, r3 := p12NetworkStart(t, f, task.ID, map[string]any{
		"kind": "listener", "tool": "pivot", "local_port": 25102, "ttl_sec": 120,
	})
	id3 := int64(r3["id"].(float64))
	ctx := context.Background()
	if err := f.s.syncSandboxKillSwitch(ctx, true); err != nil {
		t.Fatalf("kill switch on: %v", err)
	}
	fr.mu.Lock()
	emerg := fr.emergency
	fr.mu.Unlock()
	if emerg == 0 {
		t.Fatal("runner emergency-stop not called")
	}
	row3, _ := f.pg.GetNetworkSessionByID(id3)
	if row3 == nil || row3.Status != "closed" {
		t.Fatalf("session not closed on kill switch: %+v", row3)
	}
	if err := f.s.syncSandboxKillSwitch(ctx, false); err != nil {
		t.Fatalf("kill switch off: %v", err)
	}
	fr.mu.Lock()
	res := fr.resumed
	fr.mu.Unlock()
	if res == 0 {
		t.Fatal("runner resume not called")
	}

	// Agent hooks validate run context and task equality.
	riCtx := agent.WithRunInfo(ctx, agent.RunInfo{TaskID: task.ID, EngagementMode: db.EngagementModePentest})
	outMap, err := f.s.agentNetworkSessionStartHook(riCtx, agent.NetworkSessionStartRequest{
		TaskID: task.ID, Kind: "listener", Tool: "pivot", LocalPort: 25103, TTLSeconds: 120,
	})
	if err != nil || outMap["status"] != "active" {
		t.Fatalf("agent start hook: %v %v", outMap, err)
	}
	if _, err := f.s.agentNetworkSessionStartHook(riCtx, agent.NetworkSessionStartRequest{
		TaskID: task.ID + 999, Kind: "listener", Tool: "pivot", LocalPort: 25104,
	}); err == nil {
		t.Fatal("cross-task agent start accepted")
	}
	bountyCtx := agent.WithRunInfo(ctx, agent.RunInfo{TaskID: task.ID, EngagementMode: db.EngagementModeBounty})
	if _, err := f.s.agentNetworkSessionStartHook(bountyCtx, agent.NetworkSessionStartRequest{
		TaskID: task.ID, Kind: "listener", Tool: "pivot", LocalPort: 25105,
	}); err == nil {
		t.Fatal("bounty agent hook accepted")
	}
	listMap, err := f.s.agentNetworkSessionListHook(riCtx, agent.NetworkSessionStartRequest{TaskID: task.ID})
	if err != nil || len(listMap) == 0 {
		t.Fatalf("agent list hook: %v %v", listMap, err)
	}
	agentRowID := int64(outMap["id"].(float64))
	if _, err := f.s.agentNetworkSessionStopHook(riCtx, agent.NetworkSessionStartRequest{TaskID: task.ID}, agentRowID); err != nil {
		t.Fatalf("agent stop hook: %v", err)
	}
}

func TestP12NetworkSessionCleanupRequiresConfirmedCancel(t *testing.T) {
	f := newP4Fixture(t)
	restore := p8SaveCapabilitySetting(t, f)
	t.Cleanup(restore)
	task, err := f.pg.CreateTaskWithOptions("p12 cleanup confirm", "goal", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeRedteam, CompanyIDs: []int64{f.company},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(strconv.FormatInt(task.ID, 10), DeleteTaskOptions{}) })
	grantsDir := testTempDir(t)
	fr := startP12FakeRunner(t, grantsDir)
	f.s.sandboxDir = filepath.Dir(fr.sockPath)
	f.s.sandboxSocket = fr.sockPath
	f.s.sandboxGrantsDir = grantsDir
	f.s.sandboxClient = sandbox.NewClient(fr.sockPath)
	p12EnableNetworkSessions(t, f, db.EngagementModeRedteam, true)

	// Expiry with runner cancel failure keeps the session active/cleanup pending.
	st, row := p12NetworkStart(t, f, task.ID, map[string]any{
		"kind": "listener", "tool": "pivot", "local_port": 25200, "ttl_sec": 120,
	})
	if st != http.StatusCreated {
		t.Fatalf("start expiry session: %d %v", st, row)
	}
	id := int64(row["id"].(float64))
	cleanupID := int64(row["cleanup_id"].(float64))
	if _, err := f.pg.Exec(`UPDATE network_sessions SET expires_at=now()-interval '1 minute' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	fr.mu.Lock()
	fr.failCancel = true
	fr.mu.Unlock()
	if st, _ := p12NetworkList(t, f, task.ID); st != http.StatusOK {
		t.Fatalf("list with cancel failure status=%d", st)
	}
	dbRow, _ := f.pg.GetNetworkSessionByID(id)
	if dbRow == nil || dbRow.Status != "active" {
		t.Fatalf("expired session closed/verified despite cancel failure: %+v", dbRow)
	}
	item, _ := f.pg.GetRedTeamCleanupItem(task.ID, cleanupID)
	if item == nil || item.Status != "pending" {
		t.Fatalf("cleanup verified despite cancel failure: %+v", item)
	}
	fr.mu.Lock()
	fr.failCancel = false
	fr.mu.Unlock()
	if st, _ := p12NetworkList(t, f, task.ID); st != http.StatusOK {
		t.Fatalf("list retry status=%d", st)
	}
	dbRow, _ = f.pg.GetNetworkSessionByID(id)
	if dbRow == nil || dbRow.Status != "expired" {
		t.Fatalf("expired session not closed after confirmed cancel: %+v", dbRow)
	}
	item, _ = f.pg.GetRedTeamCleanupItem(task.ID, cleanupID)
	if item == nil || item.Status != "verified" {
		t.Fatalf("cleanup not verified after confirmed cancel: %+v", item)
	}

	// Kill switch with cancel failure leaves row active/cleanup pending; retry closes.
	st, row2 := p12NetworkStart(t, f, task.ID, map[string]any{
		"kind": "listener", "tool": "pivot", "local_port": 25201, "ttl_sec": 120,
	})
	if st != http.StatusCreated {
		t.Fatalf("start kill switch session: %d %v", st, row2)
	}
	id2 := int64(row2["id"].(float64))
	cleanup2 := int64(row2["cleanup_id"].(float64))
	fr.mu.Lock()
	fr.failCancel = true
	fr.mu.Unlock()
	if err := f.s.syncSandboxKillSwitch(context.Background(), true); err != nil {
		t.Fatalf("kill switch (emergency stop): %v", err)
	}
	dbRow2, _ := f.pg.GetNetworkSessionByID(id2)
	if dbRow2 == nil || dbRow2.Status != "active" {
		t.Fatalf("kill switch verified session despite cancel failure: %+v", dbRow2)
	}
	item2, _ := f.pg.GetRedTeamCleanupItem(task.ID, cleanup2)
	if item2 == nil || item2.Status != "pending" {
		t.Fatalf("kill switch verified cleanup despite cancel failure: %+v", item2)
	}
	fr.mu.Lock()
	fr.failCancel = false
	fr.mu.Unlock()
	if err := f.s.syncSandboxKillSwitch(context.Background(), true); err != nil {
		t.Fatalf("kill switch retry (emergency stop): %v", err)
	}
	dbRow2, _ = f.pg.GetNetworkSessionByID(id2)
	if dbRow2 == nil || dbRow2.Status != "closed" {
		t.Fatalf("kill switch retry did not close session: %+v", dbRow2)
	}
	item2, _ = f.pg.GetRedTeamCleanupItem(task.ID, cleanup2)
	if item2 == nil || item2.Status != "verified" {
		t.Fatalf("kill switch retry did not verify cleanup: %+v", item2)
	}
	if err := f.s.syncSandboxKillSwitch(context.Background(), false); err != nil {
		t.Fatalf("kill switch resume: %v", err)
	}

	// Orphan "starting" row with a live runner session found by RunID is
	// cancelled and closed; an absent orphan is closed as failed.
	st, orphan := p12NetworkStart(t, f, task.ID, map[string]any{
		"kind": "listener", "tool": "pivot", "local_port": 25202, "ttl_sec": 120,
	})
	if st != http.StatusCreated {
		t.Fatalf("start orphan-live session: %d %v", st, orphan)
	}
	orphanID := int64(orphan["id"].(float64))
	orphanSID := fmt.Sprint(orphan["runner_session_id"])
	if _, err := f.pg.Exec(`UPDATE network_sessions SET status='starting', runner_session_id='' WHERE id=$1`, orphanID); err != nil {
		t.Fatal(err)
	}
	if st, _ := p12NetworkList(t, f, task.ID); st != http.StatusOK {
		t.Fatalf("list orphan-live status=%d", st)
	}
	rowOL, _ := f.pg.GetNetworkSessionByID(orphanID)
	if rowOL == nil || rowOL.Status != "closed" {
		t.Fatalf("orphan live starting row not closed: %+v", rowOL)
	}
	_, _, _, canceledOL := fr.snapshot()
	foundCancel := false
	for _, cid := range canceledOL {
		if cid == orphanSID {
			foundCancel = true
		}
	}
	if !foundCancel {
		t.Fatalf("orphan live session %s was not cancelled: %v", orphanSID, canceledOL)
	}
	orphanAbsent, err := f.pg.CreateNetworkSession(&db.NetworkSession{
		TaskID: task.ID, Kind: "listener", Tool: "pivot", LocalPort: 25203,
		RunID: "orphan-absent-run", Status: "starting", ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := p12NetworkList(t, f, task.ID); st != http.StatusOK {
		t.Fatalf("list orphan-absent status=%d", st)
	}
	rowOA, _ := f.pg.GetNetworkSessionByID(orphanAbsent.ID)
	if rowOA == nil || rowOA.Status != "failed" {
		t.Fatalf("orphan absent row not failed: %+v", rowOA)
	}
}
