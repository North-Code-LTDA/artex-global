package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type verificationFixture struct {
	s        *Server
	m        *Manager
	ctx      context.Context
	cancel   context.CancelFunc
	task     *Task
	taskID   int64
	started  time.Time
	company  int64
	program  *db.Program
	policy   *db.Policy
	campaign *db.Campaign
	host     string
}

// installTestSandboxStub emulates the sidecar broker for P3 tests that drive
// verifier/reporter Bash calls against local httptest targets. Production code
// always uses the sidecar/iptables runner; this test-only hook still issues and
// revokes real egress proxy tokens and passes the same pinned-proxy env shape.
func installTestSandboxStub(t *testing.T, s *Server) {
	t.Helper()
	oldExec, oldFetch := agent.SandboxExec, agent.SandboxFetch
	agent.SandboxFetch = s.agentBountyFetch
	agent.SandboxExec = func(ctx context.Context, req agent.SandboxExecRequest) (agent.SandboxExecResult, error) {
		ri := agent.RunInfoFrom(ctx)
		if ri.TaskID <= 0 || !agent.RequiresSandbox(ri.EngagementMode) {
			return agent.SandboxExecResult{}, errors.New("test sandbox requires bounty task")
		}
		if s.m.pg.GetBool(settingEgressKillSwitch, false) {
			return agent.SandboxExecResult{}, errors.New("egress kill switch is active")
		}
		tok, err := s.egressProxy.IssueToken(ri.TaskID, time.Minute)
		if err != nil {
			return agent.SandboxExecResult{}, err
		}
		defer s.egressProxy.RevokeToken(tok)
		proxyURL := "http://task:" + tok + "@" + s.egressProxy.Addr()
		env := []string{
			"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			"HOME=" + testTempDir(t),
			"HTTP_PROXY=" + proxyURL, "HTTPS_PROXY=" + proxyURL, "ALL_PROXY=" + proxyURL,
			"http_proxy=" + proxyURL, "https_proxy=" + proxyURL, "all_proxy=" + proxyURL,
			"NO_PROXY=", "no_proxy=",
			"SSL_CERT_FILE=" + s.egressProxy.CAFile(), "CURL_CA_BUNDLE=" + s.egressProxy.CAFile(),
		}
		timeout := req.Timeout
		if timeout <= 0 {
			timeout = 120 * time.Second
		}
		cctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		cmd := exec.CommandContext(cctx, "/bin/bash", "-c", req.Command)
		if req.WorkingDir != "" {
			cmd.Dir = req.WorkingDir
		}
		cmd.Env = env
		out, runErr := cmd.CombinedOutput()
		res := agent.SandboxExecResult{Output: string(out)}
		if runErr == nil {
			res.ExitCode = 0
		} else if cctx.Err() == context.DeadlineExceeded {
			res.ExitCode, res.TimedOut = -1, true
		} else if ee, ok := runErr.(*exec.ExitError); ok {
			res.ExitCode = ee.ExitCode()
		} else {
			res.ExitCode, res.Error = -1, runErr.Error()
		}
		return res, nil
	}
	t.Cleanup(func() {
		agent.SandboxExec, agent.SandboxFetch = oldExec, oldFetch
	})
}

func saveSettingForTest(t *testing.T, d *db.DB, key string) {
	t.Helper()
	prev, had, _ := d.GetSetting(key)
	t.Cleanup(func() {
		if had {
			_ = d.SetSetting(key, prev)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, key)
		}
	})
}

func newVerificationFixture(t *testing.T) *verificationFixture {
	t.Helper()
	m, err := NewManager(testTempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	pg := m.pg
	saveSettingForTest(t, pg, "campaign_enabled")
	saveSettingForTest(t, pg, db.SettingFindingVerificationEnabled)
	saveSettingForTest(t, pg, settingEgressKillSwitch)
	saveSettingForTest(t, pg, settingEgressGuardEnabled)
	saveSettingForTest(t, pg, settingBountyNonProxyToolsEnabled)
	_ = pg.SetBool("campaign_enabled", true)
	_ = pg.SetBool(db.SettingFindingVerificationEnabled, true)
	_ = pg.SetBool(settingEgressKillSwitch, false)
	_ = pg.SetBool(settingEgressGuardEnabled, true)
	_ = pg.SetBool(settingBountyNonProxyToolsEnabled, false)

	suffix := time.Now().UnixNano()
	f := &verificationFixture{started: time.Now().Add(-time.Second)}
	f.host = fmt.Sprintf("api-%d.p3.example", suffix)
	coID, _, err := pg.Companies().UpsertCompany(fmt.Sprintf("P3 Verify Co %d", suffix), "")
	if err != nil {
		t.Fatal(err)
	}
	f.company = coID
	t.Cleanup(func() { _, _ = pg.Companies().DeleteCompanyWithAssets(coID, true) })
	if _, _, _, errs := pg.Companies().AddScope(coID, []string{f.host, "127.0.0.1/32"}, "p3 verification test"); len(errs) > 0 {
		t.Fatalf("AddScope: %v", errs)
	}
	prog, err := pg.CreateProgram(db.ProgramCreateInput{CompanyID: coID, Name: fmt.Sprintf("P3 Verify Prog %d", suffix)})
	if err != nil {
		t.Fatal(err)
	}
	f.program = prog
	t.Cleanup(func() { _ = pg.DeleteProgram(prog.ID) })
	pol, err := pg.CreatePolicy(prog.ID, db.PolicyInput{
		Name:       "P3 Verify Policy",
		Exclusions: []db.PolicyExclusion{{Type: "subdomain", Value: "excluded." + f.host}},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.policy = pol
	t.Cleanup(func() { _ = pg.DeletePolicy(pol.ID) })
	camp, err := pg.CreateCampaign(db.CampaignCreateInput{
		ProgramID: prog.ID, PolicyID: pol.ID, Name: fmt.Sprintf("P3 Verify Camp %d", suffix),
		Budget: db.Budget{
			TimeSeconds: 3600, MaxTokens: 500000, MaxCostUSD: 100,
			Pricing: db.BudgetPricing{InputUSDPerMillion: 1, OutputUSDPerMillion: 2},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.campaign = camp
	t.Cleanup(func() { _ = pg.DeleteCampaign(camp.ID) })

	f.ctx, f.cancel = context.WithCancel(context.Background())
	dataDir := testTempDir(t)
	f.s = New(f.ctx, m, dataDir, dataDir, dataDir)
	f.m = m
	f.s.egressResolver = fakeEgressResolver{f.host: {net.ParseIP("127.0.0.1")}}
	installTestSandboxStub(t, f.s)
	t.Cleanup(func() {
		f.cancel()
		waitVerificationIdle(t, f.s)
		if f.task != nil {
			_, _ = pg.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_verifications WHERE task_id=$1)`, f.taskID)
			_, _ = m.DeleteTask(f.task.ID, DeleteTaskOptions{})
		}
		_, _ = pg.Exec(`DELETE FROM conversations WHERE agent_key='reporter' AND created_at >= $1`, f.started)
	})
	task, err := m.CreateTaskWithOptions("p3 verify task", "find vulnerabilities", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeBounty, CampaignID: &camp.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.task = task
	f.taskID, _ = strconv.ParseInt(task.ID, 10, 64)
	return f
}

func waitVerificationIdle(t *testing.T, s *Server) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		s.chatMu.Lock()
		busy := len(s.chatBusy)
		s.chatMu.Unlock()
		s.queueMu.Lock()
		active := 0
		for _, n := range s.triggerActive {
			active += n
		}
		s.queueMu.Unlock()
		if busy == 0 && active == 0 {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("verification/trigger work did not become idle")
}

func disableReporterForTest(t *testing.T, pg *db.DB) {
	t.Helper()
	var enabled bool
	if err := pg.QueryRow(`SELECT enabled FROM agents WHERE key='reporter'`).Scan(&enabled); err != nil {
		return
	}
	_, _ = pg.Exec(`UPDATE agents SET enabled=false WHERE key='reporter'`)
	t.Cleanup(func() { _, _ = pg.Exec(`UPDATE agents SET enabled=$1 WHERE key='reporter'`, enabled) })
}

func toolEventsWithUsage(id, name string, input any, inTok, outTok int) []llm.StreamEvent {
	raw, _ := json.Marshal(input)
	return []llm.StreamEvent{
		{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: inTok}},
		{Type: llm.SEToolUseStart, ToolID: id, ToolName: name},
		{Type: llm.SEToolInputJSON, Text: string(raw)},
		{Type: llm.SEMessageDelta, StopReason: "tool_use", Usage: llm.Usage{OutputTokens: outTok}},
	}
}

func textEventsWithUsage(text string, inTok, outTok int) []llm.StreamEvent {
	return []llm.StreamEvent{
		{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: inTok}},
		{Type: llm.SETextDelta, Text: text},
		{Type: llm.SEMessageDelta, StopReason: "end_turn", Usage: llm.Usage{OutputTokens: outTok}},
	}
}

func messagesJSON(req llm.CompletionRequest) string {
	raw, _ := json.Marshal(req.Messages)
	return string(raw)
}

func TestFindingVerificationRunnerReproduciblePinnedProxyBudgetAndSanitization(t *testing.T) {
	f := newVerificationFixture(t)
	s, pg := f.s, f.m.pg
	disableReporterForTest(t, pg)

	var hits atomic.Int32
	var mu sync.Mutex
	var gotHost, gotPath string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		mu.Lock()
		gotHost, gotPath = r.Host, r.URL.Path
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"email":"alice@example.com","status":"reproduced"}`))
	}))
	defer target.Close()
	u, _ := url.Parse(target.URL)
	targetURL := "http://" + f.host + ":" + u.Port() + "/repro"

	var stepErrs []string
	var stepMu sync.Mutex
	addErr := func(format string, args ...any) {
		stepMu.Lock()
		stepErrs = append(stepErrs, fmt.Sprintf(format, args...))
		stepMu.Unlock()
	}
	prov := &scriptedProvider{}
	prov.step = func(call int, req llm.CompletionRequest) []llm.StreamEvent {
		for _, td := range req.Tools {
			allowed := false
			for _, a := range verifierAllowedTools {
				if td.Name == a {
					allowed = true
					break
				}
			}
			if !allowed {
				addErr("call %d exposed forbidden tool %q", call, td.Name)
			}
		}
		switch call {
		case 1:
			return toolEventsWithUsage("v1", "get_finding_verification_context", map[string]any{}, 120, 30)
		case 2:
			msgs := messagesJSON(req)
			if !strings.Contains(msgs, "untrusted_warning") || !strings.Contains(msgs, f.host) {
				addErr("context dossier missing snapshot/untrusted warning: %s", msgs)
			}
			if strings.Contains(msgs, "supersecret") || strings.Contains(msgs, "alice@example.com") {
				addErr("clean context leaked raw evidence secrets: %s", msgs[:min(len(msgs), 600)])
			}
			return toolEventsWithUsage("v2", "Bash", map[string]any{"command": "curl -sS " + targetURL}, 150, 40)
		case 3:
			msgs := messagesJSON(req)
			if !strings.Contains(msgs, "alice@example.com") {
				addErr("verifier did not observe target output through pinned proxy: %s", msgs[:min(len(msgs), 800)])
			}
			return toolEventsWithUsage("v3", "record_finding_verification_result", map[string]any{
				"verdict":   "verified",
				"summary":   "IDOR reproduced for alice@example.com",
				"rationale": "Target response shows another user's record; severity high by policy rubric.",
				"evidence":  "curl output: alice@example.com password=supersecret status reproduced",
				"checks": map[string]any{
					"scope_ok": true, "reproducible": true, "evidence_ok": true, "impact_ok": true,
					"severity_ok": true, "duplicate_checked": true, "pii_checked": true,
				},
				"severity_verdict": "high",
				"pii_secrets":      []string{"email at /repro"},
			}, 200, 50)
		case 4:
			return textEventsWithUsage("verified", 80, 20)
		default:
			addErr("unexpected extra provider call %d", call)
			return textEventsWithUsage("unexpected", 10, 5)
		}
	}
	s.chatAgent = agent.NewChatAgent(prov, "test", s.m.dir, nil, 10000)

	rec, err := s.evidenceStore().Record(context.Background(), db.RecordFindingInput{
		TaskID: f.taskID, ExplorationID: f.task.ExpID, Worker: "test",
		VulnClass: "IDOR", Name: "profile leak", Severity: "high",
		Summary: "user can read other profile", Evidence: "GET " + targetURL + " HTTP/1.1\npassword=supersecret",
		Endpoint: "/repro", Parameter: "id", RootCause: "missing ownership check",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := pg.ListFindingVerifications(context.Background(), rec.FindingID)
	if err != nil || len(rows) != 1 || rows[0].Status != db.VerificationJobQueued {
		t.Fatalf("auto verification not queued: %+v err=%v", rows, err)
	}
	verifID := rows[0].ID
	convID := *rows[0].ConversationID

	s.dispatchQueuedVerifications(f.ctx)
	deadline := time.Now().Add(15 * time.Second)
	var done *db.FindingVerification
	for time.Now().Before(deadline) {
		v, _ := pg.FindingVerificationByID(context.Background(), verifID)
		if v != nil && (v.Status == db.VerificationJobCompleted || v.Status == db.VerificationJobFailed || v.Status == db.VerificationJobStopped) {
			done = v
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	waitVerificationIdle(t, s)
	if done == nil {
		t.Fatal("verification did not finish in time")
	}
	if len(stepErrs) > 0 {
		t.Fatalf("provider observations: %v", stepErrs)
	}
	if done.Status != db.VerificationJobCompleted || done.Verdict != db.VerificationVerified || done.Error != "" {
		t.Fatalf("verification result wrong: %+v", done)
	}
	if !done.Checks.ScopeOK || !done.Checks.Reproducible || !done.Checks.EvidenceOK || !done.Checks.ImpactOK || !done.Checks.SeverityOK || !done.Checks.DuplicateChecked || !done.Checks.PIIChecked || done.SeverityVerdict != "high" {
		t.Fatalf("checks/severity wrong: %+v", done)
	}
	if done.Usage.InputTokens <= 0 || done.Usage.OutputTokens <= 0 || !done.Usage.BudgetAccounted || done.Usage.NetworkToolCalls < 1 || done.Usage.ToolCalls < 3 || done.Usage.LLMCalls != 4 {
		t.Fatalf("usage accounting wrong (want 4 provider calls): %+v", done.Usage)
	}
	for _, raw := range []string{"alice@example.com", "supersecret"} {
		if strings.Contains(done.Summary+done.Rationale+done.Evidence+strings.Join(done.PIISecrets, " "), raw) {
			t.Fatalf("verification record leaked %q: %+v", raw, done)
		}
	}
	if !strings.Contains(strings.Join(done.PIISecrets, " "), "email") {
		t.Fatalf("pii_secrets missing: %v", done.PIISecrets)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected exactly one minimal target request, hits=%d", hits.Load())
	}
	mu.Lock()
	host, path := gotHost, gotPath
	mu.Unlock()
	if !strings.HasPrefix(host, f.host) {
		t.Fatalf("proxy did not preserve target Host: %q (host=%s)", host, f.host)
	}
	if path != "/repro" {
		t.Fatalf("proxy path=%q want /repro", path)
	}

	// Conversation activity persists only sanitized verifier output.
	acts, _, err := pg.ConvActivityList(convID, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var allActs strings.Builder
	for _, a := range acts {
		allActs.WriteString(a.Summary)
		allActs.WriteString(a.Detail)
	}
	for _, raw := range []string{"alice@example.com", "supersecret"} {
		if strings.Contains(allActs.String(), raw) {
			t.Fatalf("verifier conversation activity leaked %q", raw)
		}
	}

	// Shared task/campaign budget counters and soft request metric consumed.
	var taskTokConsumed, taskTokReserved int64
	if err := pg.QueryRow(`SELECT tokens_consumed, tokens_reserved FROM task_campaign_state WHERE task_id=$1`, f.taskID).Scan(&taskTokConsumed, &taskTokReserved); err != nil {
		t.Fatal(err)
	}
	if taskTokConsumed <= 0 || taskTokReserved != 0 {
		t.Fatalf("task budget accounting wrong consumed=%d reserved=%d", taskTokConsumed, taskTokReserved)
	}
	var campTokConsumed int64
	if err := pg.QueryRow(`SELECT tokens_consumed FROM campaign_budget_state WHERE campaign_id=$1`, f.campaign.ID).Scan(&campTokConsumed); err != nil {
		t.Fatal(err)
	}
	if campTokConsumed <= 0 {
		t.Fatal("campaign budget not charged")
	}
	observed, err := pg.ObservedRequestsApproxForTask(f.taskID)
	if err != nil || observed < 1 {
		t.Fatalf("verifier network tool call not counted in observed requests: %d err=%v", observed, err)
	}
	var bashRows int
	if err := pg.QueryRow(`SELECT count(*) FROM tool_usage WHERE task_id=$1 AND agent_key=$2 AND lower(tool_key)='bash'`, f.taskID, db.FindingVerifierAgentKey).Scan(&bashRows); err != nil || bashRows != 1 {
		t.Fatalf("verifier tool_usage rows=%d err=%v", bashRows, err)
	}
	fnd, _ := pg.GetFinding(rec.FindingID)
	if fnd.VerificationStatus != db.VerificationVerified || fnd.ReportFinal || fnd.VerifiedAt == nil || fnd.Status != db.FindingPending {
		t.Fatalf("finding lifecycle wrong: %+v", fnd)
	}
	// All observed tool lists only contain the whitelisted clean-run tools, and
	// every whitelisted tool is actually available in the clean session.
	seenTools := map[string]bool{}
	for _, names := range prov.allToolNames() {
		for _, name := range names {
			seenTools[name] = true
			ok := false
			for _, allowed := range verifierAllowedTools {
				if name == allowed {
					ok = true
				}
			}
			if !ok {
				t.Fatalf("provider saw non-whitelisted tool %q in %v", name, names)
			}
		}
	}
	for _, want := range verifierAllowedTools {
		if !seenTools[want] {
			t.Fatalf("clean verifier session missing allowed tool %q (seen=%v)", want, seenTools)
		}
	}
}

func recordFixtureFinding(t *testing.T, f *verificationFixture, name, endpoint, root string) *db.RecordedFinding {
	t.Helper()
	rec, err := f.s.evidenceStore().Record(context.Background(), db.RecordFindingInput{
		TaskID: f.taskID, ExplorationID: f.task.ExpID, Worker: "test",
		VulnClass: "IDOR", Name: name, Severity: "high",
		Summary: "candidate summary", Evidence: "GET /api/users/2?id=2 HTTP/1.1",
		Endpoint: endpoint, Parameter: "id", RootCause: root,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func waitVerificationTerminal(t *testing.T, pg *db.DB, verifID int64) *db.FindingVerification {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		v, err := pg.FindingVerificationByID(context.Background(), verifID)
		if err == nil && v != nil && (v.Status == db.VerificationJobCompleted || v.Status == db.VerificationJobFailed || v.Status == db.VerificationJobStopped) {
			return v
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("verification did not reach terminal state")
	return nil
}

type failingVerificationProvider struct{ err error }

func (p failingVerificationProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, p.err
}
func (p failingVerificationProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{}, p.err)
	}
}

type cancelAfterStagingProvider struct {
	entered chan struct{}
	calls   atomic.Int32
}

func (p *cancelAfterStagingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	var msg llm.Message
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		if ev.Type == llm.SEToolUseStart {
			msg = llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: ev.ToolID, Name: ev.ToolName}}}
		}
	}
	return msg, "tool_use", llm.Usage{}, nil
}
func (p *cancelAfterStagingProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		n := p.calls.Add(1)
		if n == 1 {
			for _, ev := range toolEventsWithUsage("staged", "record_finding_verification_result", map[string]any{
				"verdict": "verified", "summary": "staged verified",
				"rationale": "would be verified if turn completed", "evidence": "GET /r -> 200",
				"checks":           map[string]any{"scope_ok": true, "reproducible": true, "evidence_ok": true, "impact_ok": true, "severity_ok": true, "duplicate_checked": true, "pii_checked": true},
				"severity_verdict": "high",
			}, 100, 20) {
				if !yield(ev, nil) {
					return
				}
			}
			return
		}
		close(p.entered)
		<-ctx.Done()
		yield(llm.StreamEvent{}, ctx.Err())
	}
}

func TestFindingVerificationFailuresNeverConfirm(t *testing.T) {
	t.Run("llm unavailable", func(t *testing.T) {
		f := newVerificationFixture(t)
		s, pg := f.s, f.m.pg
		disableReporterForTest(t, pg)
		rec := recordFixtureFinding(t, f, "unavailable", "/api/users/2", "missing ownership check")
		rows, err := pg.ListFindingVerifications(context.Background(), rec.FindingID)
		if err != nil || len(rows) != 1 {
			t.Fatalf("auto queue missing: %+v %v", rows, err)
		}
		// A report written before verification is explicitly a non-final draft.
		if _, err := pg.SetFindingReportVersionByNodeID(context.Background(), rec.NodeID, "## draft", nil); err != nil {
			t.Fatal(err)
		}
		if fnd, _ := pg.GetFinding(rec.FindingID); fnd.ReportFinal || fnd.Report == "" {
			t.Fatalf("pre-verification report must be draft: %+v", fnd)
		}
		s.chatAgent = nil
		s.dispatchQueuedVerifications(f.ctx)
		done := waitVerificationTerminal(t, pg, rows[0].ID)
		waitVerificationIdle(t, s)
		if done.Status != db.VerificationJobFailed || done.Verdict != "" {
			t.Fatalf("LLM-unavailable verification state=%+v", done)
		}
		fnd, _ := pg.GetFinding(rec.FindingID)
		if fnd.VerificationStatus != db.VerificationError || fnd.ReportFinal || fnd.VerifiedAt != nil || fnd.Report != "## draft" {
			t.Fatalf("LLM unavailable confirmed finding or marked report final: %+v", fnd)
		}
	})

	t.Run("provider error and missing verdict", func(t *testing.T) {
		f := newVerificationFixture(t)
		s, pg := f.s, f.m.pg
		disableReporterForTest(t, pg)
		recPos := recordFixtureFinding(t, f, "provider error", "/api/a", "root a")
		rowsPos, _ := pg.ListFindingVerifications(context.Background(), recPos.FindingID)
		s.chatAgent = agent.NewChatAgent(failingVerificationProvider{err: errors.New("provider down")}, "test", s.m.dir, nil, 10000)
		s.dispatchQueuedVerifications(f.ctx)
		donePos := waitVerificationTerminal(t, pg, rowsPos[0].ID)
		waitVerificationIdle(t, s)
		if donePos.Status != db.VerificationJobFailed || !strings.Contains(donePos.Error, "provider down") {
			t.Fatalf("provider error not sealed: %+v", donePos)
		}
		if fnd, _ := pg.GetFinding(recPos.FindingID); fnd.VerificationStatus != db.VerificationError || fnd.VerifiedAt != nil {
			t.Fatalf("provider error confirmed finding: %+v", fnd)
		}

		recNoVerdict := recordFixtureFinding(t, f, "no verdict", "/api/b", "root b")
		rowsNo, _ := pg.ListFindingVerifications(context.Background(), recNoVerdict.FindingID)
		prov := &scriptedProvider{step: func(int, llm.CompletionRequest) []llm.StreamEvent {
			return textEventsWithUsage("finished without verdict", 50, 10)
		}}
		s.chatAgent = agent.NewChatAgent(prov, "test", s.m.dir, nil, 10000)
		s.dispatchQueuedVerifications(f.ctx)
		doneNo := waitVerificationTerminal(t, pg, rowsNo[0].ID)
		waitVerificationIdle(t, s)
		if doneNo.Status != db.VerificationJobFailed || !strings.Contains(doneNo.Error, "without saving a verdict") || doneNo.Verdict != "" {
			t.Fatalf("missing verdict not sealed failed: %+v", doneNo)
		}
		if fnd, _ := pg.GetFinding(recNoVerdict.FindingID); fnd.VerificationStatus != db.VerificationError {
			t.Fatalf("missing verdict confirmed finding: %+v", fnd)
		}
	})

	t.Run("cancel after staged verdict clears verdict", func(t *testing.T) {
		f := newVerificationFixture(t)
		s, pg := f.s, f.m.pg
		disableReporterForTest(t, pg)
		rec := recordFixtureFinding(t, f, "cancel staged", "/api/cancel", "root cancel")
		rows, _ := pg.ListFindingVerifications(context.Background(), rec.FindingID)
		convID := *rows[0].ConversationID
		prov := &cancelAfterStagingProvider{entered: make(chan struct{})}
		s.chatAgent = agent.NewChatAgent(prov, "test", s.m.dir, nil, 10000)
		s.dispatchQueuedVerifications(f.ctx)
		select {
		case <-prov.entered:
		case <-time.After(10 * time.Second):
			t.Fatal("provider did not reach second call")
		}
		if fndRun, _ := pg.GetFinding(rec.FindingID); fndRun.VerificationStatus != db.VerificationRunning {
			t.Fatalf("finding should be verifying during run: %+v", fndRun)
		}
		// Wait until the staged verdict is persisted, then stop the session.
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			v, _ := pg.FindingVerificationByID(context.Background(), rows[0].ID)
			if v != nil && v.Verdict == db.VerificationVerified {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		// API must never present a staged verdict as confirmed while running.
		listReq := httptest.NewRequest(http.MethodGet, "/", nil)
		listReq.SetPathValue("id", strconv.FormatInt(rec.FindingID, 10))
		listW := httptest.NewRecorder()
		s.listFindingVerification(listW, listReq)
		if listW.Code != http.StatusOK || strings.Contains(listW.Body.String(), `"verdict":"verified"`) || strings.Contains(listW.Body.String(), "staged verified") {
			t.Fatalf("API exposed staged verdict while running: %d %s", listW.Code, listW.Body.String())
		}
		s.cancelConversation(convID)
		done := waitVerificationTerminal(t, pg, rows[0].ID)
		waitVerificationIdle(t, s)
		if done.Status != db.VerificationJobStopped || done.Verdict != "" {
			t.Fatalf("canceled verification retained verdict: %+v", done)
		}
		if fnd, _ := pg.GetFinding(rec.FindingID); fnd.VerificationStatus != db.VerificationError || fnd.VerifiedAt != nil || fnd.ReportFinal {
			t.Fatalf("canceled verification confirmed finding: %+v", fnd)
		}
	})

	t.Run("timeout after staged verdict clears verdict", func(t *testing.T) {
		f := newVerificationFixture(t)
		s, pg := f.s, f.m.pg
		disableReporterForTest(t, pg)
		var oldSecs int
		if err := pg.QueryRow(`SELECT run_seconds FROM agents WHERE key=$1`, db.FindingVerifierAgentKey).Scan(&oldSecs); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = pg.Exec(`UPDATE agents SET run_seconds=$1 WHERE key=$2`, oldSecs, db.FindingVerifierAgentKey)
		})
		if _, err := pg.Exec(`UPDATE agents SET run_seconds=1 WHERE key=$1`, db.FindingVerifierAgentKey); err != nil {
			t.Fatal(err)
		}
		rec := recordFixtureFinding(t, f, "timeout staged", "/api/timeout", "root timeout")
		rows, _ := pg.ListFindingVerifications(context.Background(), rec.FindingID)
		prov := &cancelAfterStagingProvider{entered: make(chan struct{})}
		s.chatAgent = agent.NewChatAgent(prov, "test", s.m.dir, nil, 10000)
		s.dispatchQueuedVerifications(f.ctx)
		done := waitVerificationTerminal(t, pg, rows[0].ID)
		waitVerificationIdle(t, s)
		if done.Status != db.VerificationJobStopped || done.Verdict != "" || !strings.Contains(done.Error, "timed out") {
			t.Fatalf("timeout verification not sealed safe: %+v", done)
		}
		if fnd, _ := pg.GetFinding(rec.FindingID); fnd.VerificationStatus != db.VerificationError || fnd.VerifiedAt != nil || fnd.ReportFinal {
			t.Fatalf("timed-out verification confirmed finding: %+v", fnd)
		}
	})

	t.Run("flag disabled mid-run prevents confirmation", func(t *testing.T) {
		f := newVerificationFixture(t)
		s, pg := f.s, f.m.pg
		disableReporterForTest(t, pg)
		rec := recordFixtureFinding(t, f, "flag off midrun", "/api/flagoff", "root flagoff")
		rows, _ := pg.ListFindingVerifications(context.Background(), rec.FindingID)
		entered := make(chan struct{})
		release := make(chan struct{})
		var releaseOnce sync.Once
		releaseFn := func() { releaseOnce.Do(func() { close(release) }) }
		defer releaseFn()
		prov := &scriptedProvider{}
		prov.step = func(call int, req llm.CompletionRequest) []llm.StreamEvent {
			switch call {
			case 1:
				return toolEventsWithUsage("g1", "record_finding_verification_result", map[string]any{
					"verdict": "verified", "summary": "staged verified", "rationale": "would confirm if flag stays on",
					"evidence":         "GET /flagoff -> 200",
					"checks":           map[string]any{"scope_ok": true, "reproducible": true, "evidence_ok": true, "impact_ok": true, "severity_ok": true, "duplicate_checked": true, "pii_checked": true},
					"severity_verdict": "high",
				}, 100, 20)
			case 2:
				close(entered)
				<-release
				return textEventsWithUsage("finished after flag off", 40, 10)
			default:
				return textEventsWithUsage("done", 20, 5)
			}
		}
		s.chatAgent = agent.NewChatAgent(prov, "test", s.m.dir, nil, 10000)
		s.dispatchQueuedVerifications(f.ctx)
		select {
		case <-entered:
		case <-time.After(10 * time.Second):
			t.Fatal("provider did not reach second call")
		}
		if err := pg.SetBool(db.SettingFindingVerificationEnabled, false); err != nil {
			t.Fatal(err)
		}
		releaseFn()
		done := waitVerificationTerminal(t, pg, rows[0].ID)
		waitVerificationIdle(t, s)
		if done.Status != db.VerificationJobFailed || done.Verdict != "" || !strings.Contains(done.Error, "disabled") {
			t.Fatalf("flag-off verification not sealed failed: %+v", done)
		}
		if fnd, _ := pg.GetFinding(rec.FindingID); fnd.VerificationStatus != db.VerificationError || fnd.VerifiedAt != nil || fnd.ReportFinal {
			t.Fatalf("flag-off mid-run confirmed finding: %+v", fnd)
		}
	})
}

func TestFindingVerificationNonReproducibleOutOfScopeIntermittentDuplicate(t *testing.T) {
	t.Run("out of scope blocked by guard", func(t *testing.T) {
		f := newVerificationFixture(t)
		s, pg := f.s, f.m.pg
		disableReporterForTest(t, pg)
		excludedHost := "excluded." + f.host
		s.egressResolver = fakeEgressResolver{f.host: {net.ParseIP("127.0.0.1")}, excludedHost: {net.ParseIP("127.0.0.1")}}
		var hits atomic.Int32
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			_, _ = w.Write([]byte("should-not-be-reached"))
		}))
		defer target.Close()
		u, _ := url.Parse(target.URL)
		blockedURL := "http://" + excludedHost + ":" + u.Port() + "/leak"
		prov := &scriptedProvider{}
		var sawBlocked bool
		prov.step = func(call int, req llm.CompletionRequest) []llm.StreamEvent {
			switch call {
			case 1:
				return toolEventsWithUsage("o1", "get_finding_verification_context", map[string]any{}, 100, 20)
			case 2:
				return toolEventsWithUsage("o2", "Bash", map[string]any{"command": "curl -sS " + blockedURL}, 120, 20)
			case 3:
				msgs := messagesJSON(req)
				if strings.Contains(msgs, "egress") || strings.Contains(msgs, "not allowed") || strings.Contains(msgs, "excluded") || strings.Contains(msgs, "blocked") {
					sawBlocked = true
				}
				return toolEventsWithUsage("o3", "record_finding_verification_result", map[string]any{
					"verdict": "needs_evidence", "summary": "target excluded from scope",
					"rationale": "Guard blocked the request because the target is excluded by policy.",
					"evidence":  "Egress guard blocked the excluded host request; cannot reproduce in scope.",
					"checks":    map[string]any{"scope_ok": false, "reproducible": false, "evidence_ok": true, "impact_ok": false, "severity_ok": false, "duplicate_checked": true, "pii_checked": true},
				}, 140, 30)
			default:
				return textEventsWithUsage("needs evidence", 50, 10)
			}
		}
		s.chatAgent = agent.NewChatAgent(prov, "test", s.m.dir, nil, 10000)
		rec := recordFixtureFinding(t, f, "scope blocked", "/api/leak", "excluded target")
		rows, _ := pg.ListFindingVerifications(context.Background(), rec.FindingID)
		s.dispatchQueuedVerifications(f.ctx)
		done := waitVerificationTerminal(t, pg, rows[0].ID)
		waitVerificationIdle(t, s)
		if done.Status != db.VerificationJobCompleted || done.Verdict != db.VerificationNeedsEvidence || done.Checks.ScopeOK {
			t.Fatalf("out-of-scope verdict wrong: %+v", done)
		}
		if hits.Load() != 0 {
			t.Fatalf("out-of-scope target was reached hits=%d", hits.Load())
		}
		if !sawBlocked {
			t.Fatal("verifier did not observe explicit egress block")
		}
		if fnd, _ := pg.GetFinding(rec.FindingID); fnd.VerificationStatus != db.VerificationNeedsEvidence || fnd.VerifiedAt != nil || fnd.ReportFinal {
			t.Fatalf("out-of-scope finding state wrong: %+v", fnd)
		}
	})

	t.Run("intermittent non reproducible stays unverified", func(t *testing.T) {
		f := newVerificationFixture(t)
		s, pg := f.s, f.m.pg
		disableReporterForTest(t, pg)
		var hits atomic.Int32
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := hits.Add(1)
			if n == 1 {
				_, _ = w.Write([]byte(`{"email":"alice@example.com","status":"leak"}`))
				return
			}
			http.Error(w, "temporary upstream error", http.StatusInternalServerError)
		}))
		defer target.Close()
		u, _ := url.Parse(target.URL)
		targetURL := "http://" + f.host + ":" + u.Port() + "/flaky"
		prov := &scriptedProvider{}
		prov.step = func(call int, req llm.CompletionRequest) []llm.StreamEvent {
			switch call {
			case 1:
				return toolEventsWithUsage("i1", "get_finding_verification_context", map[string]any{}, 100, 20)
			case 2:
				return toolEventsWithUsage("i2", "Bash", map[string]any{"command": "curl -sS " + targetURL}, 120, 20)
			case 3:
				return toolEventsWithUsage("i3", "Bash", map[string]any{"command": "curl -sS " + targetURL}, 140, 20)
			case 4:
				return toolEventsWithUsage("i4", "record_finding_verification_result", map[string]any{
					"verdict": "needs_evidence", "summary": "intermittent behavior alice@example.com",
					"rationale":   "First response leaked data but repeat returned 500; cannot reliably reproduce.",
					"evidence":    "Run 1: 200 with leak alice@example.com; run 2: 500 temporary error.",
					"checks":      map[string]any{"scope_ok": true, "reproducible": false, "evidence_ok": true, "impact_ok": false, "severity_ok": false, "duplicate_checked": true, "pii_checked": true},
					"pii_secrets": []string{"email at /flaky"},
				}, 160, 30)
			default:
				return textEventsWithUsage("intermittent needs evidence", 60, 10)
			}
		}
		s.chatAgent = agent.NewChatAgent(prov, "test", s.m.dir, nil, 10000)
		rec := recordFixtureFinding(t, f, "intermittent", "/flaky", "race")
		rows, _ := pg.ListFindingVerifications(context.Background(), rec.FindingID)
		s.dispatchQueuedVerifications(f.ctx)
		done := waitVerificationTerminal(t, pg, rows[0].ID)
		waitVerificationIdle(t, s)
		if hits.Load() != 2 {
			t.Fatalf("expected two minimal checks, hits=%d", hits.Load())
		}
		if done.Status != db.VerificationJobCompleted || done.Verdict != db.VerificationNeedsEvidence || done.Checks.Reproducible {
			t.Fatalf("intermittent verdict wrong: %+v", done)
		}
		if fnd, _ := pg.GetFinding(rec.FindingID); fnd.VerificationStatus != db.VerificationNeedsEvidence || fnd.VerifiedAt != nil || fnd.ReportFinal {
			t.Fatalf("intermittent finding must not be verified: %+v", fnd)
		}
		acts, _, _ := pg.ConvActivityList(*rows[0].ConversationID, 0, 1000)
		var all strings.Builder
		for _, a := range acts {
			all.WriteString(a.Summary)
			all.WriteString(a.Detail)
		}
		if strings.Contains(all.String(), "alice@example.com") {
			t.Fatal("intermittent verifier activity leaked raw email")
		}
	})

	t.Run("duplicate verdict links without deleting", func(t *testing.T) {
		f := newVerificationFixture(t)
		s, pg := f.s, f.m.pg
		disableReporterForTest(t, pg)
		_ = pg.SetBool(db.SettingFindingVerificationEnabled, false)
		first := recordFixtureFinding(t, f, "original", "/api/users/2", "missing ownership check")
		second := recordFixtureFinding(t, f, "duplicate candidate", "/api/admin/config", "debug flag exposed")
		_ = pg.SetBool(db.SettingFindingVerificationEnabled, true)
		v, created, err := pg.CreateFindingVerification(context.Background(), second.FindingID, "manual")
		if err != nil || !created || v == nil || v.ConversationID == nil {
			t.Fatalf("manual request: %+v %v %v", v, created, err)
		}
		prov := &scriptedProvider{}
		prov.step = func(call int, req llm.CompletionRequest) []llm.StreamEvent {
			if call == 1 {
				return toolEventsWithUsage("d1", "get_finding_verification_context", map[string]any{}, 100, 20)
			}
			if call == 2 {
				return toolEventsWithUsage("d2", "record_finding_verification_result", map[string]any{
					"verdict": "duplicate", "summary": "same finding as original",
					"rationale":        "Verified as duplicate of finding #" + strconv.FormatInt(first.FindingID, 10),
					"evidence":         "Candidate shares the same root cause and affects the same asset; no new request needed.",
					"checks":           map[string]any{"scope_ok": true, "reproducible": true, "evidence_ok": true, "impact_ok": true, "severity_ok": true, "duplicate_checked": true, "pii_checked": true},
					"severity_verdict": "high", "duplicate_of_id": first.FindingID,
				}, 130, 25)
			}
			return textEventsWithUsage("duplicate", 40, 10)
		}
		s.chatAgent = agent.NewChatAgent(prov, "test", s.m.dir, nil, 10000)
		s.dispatchQueuedVerifications(f.ctx)
		done := waitVerificationTerminal(t, pg, v.ID)
		waitVerificationIdle(t, s)
		if done.Status != db.VerificationJobCompleted || done.Verdict != db.VerificationDuplicate || done.DuplicateOfID == nil || *done.DuplicateOfID != first.FindingID {
			t.Fatalf("duplicate verification row wrong: %+v", done)
		}
		f2, err := pg.GetFinding(second.FindingID)
		if err != nil || f2 == nil || f2.VerificationStatus != db.VerificationDuplicate || f2.Status != db.FindingDuplicate || f2.DuplicateOfID == nil || *f2.DuplicateOfID != first.FindingID || f2.ReportFinal {
			t.Fatalf("duplicate finding link wrong: %+v err=%v", f2, err)
		}
		if f1, err := pg.GetFinding(first.FindingID); err != nil || f1 == nil {
			t.Fatalf("duplicate deleted original finding: %v %v", f1, err)
		}
	})
}

func TestFindingVerificationAPIWorkflowSubmissionGateAndReporterTrigger(t *testing.T) {
	f := newVerificationFixture(t)
	s, pg := f.s, f.m.pg
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var raw []byte
		if body != nil {
			raw, err = json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, req)
		return w
	}
	// Record without auto queue so the API request path is exercised explicitly.
	if err := pg.SetBool(db.SettingFindingVerificationEnabled, false); err != nil {
		t.Fatal(err)
	}
	rec := recordFixtureFinding(t, f, "api finding", "/api/users/9", "missing ownership check")
	if err := pg.SetBool(db.SettingFindingVerificationEnabled, true); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.SetFindingReportVersionByNodeID(context.Background(), rec.NodeID, "## Draft report", nil); err != nil {
		t.Fatal(err)
	}
	listPath := fmt.Sprintf("/api/exploration/findings/%d/verifications", rec.FindingID)
	decisionPath := listPath + "/decision"

	// Campaign flag gate: route is 404 when campaign subsystem is disabled.
	if err := s.setCampaignEnabled(false); err != nil {
		t.Fatal(err)
	}
	if w := do("GET", listPath, nil); w.Code != 404 {
		t.Fatalf("campaign disabled GET status=%d body=%s", w.Code, w.Body.String())
	}
	if err := s.setCampaignEnabled(true); err != nil {
		t.Fatal(err)
	}
	// Default-safe feature flag: listing works but actions are 403 when off.
	_ = pg.SetBool(db.SettingFindingVerificationEnabled, false)
	w := do("GET", listPath, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"enabled":false`) || !strings.Contains(w.Body.String(), `"verification_status":"unverified"`) {
		t.Fatalf("disabled GET: %d %s", w.Code, w.Body.String())
	}
	if w = do("POST", listPath, map[string]any{"kind": "manual"}); w.Code != 403 {
		t.Fatalf("disabled POST status=%d body=%s", w.Code, w.Body.String())
	}
	if w = do("POST", decisionPath, map[string]any{"verdict": "verified", "summary": "x", "rationale": "y", "severity_verdict": "high"}); w.Code != 403 {
		t.Fatalf("disabled manual decision status=%d body=%s", w.Code, w.Body.String())
	}
	if rows, _ := pg.ListFindingVerifications(context.Background(), rec.FindingID); len(rows) != 0 {
		t.Fatalf("disabled action created rows: %+v", rows)
	}
	_ = pg.SetBool(db.SettingFindingVerificationEnabled, true)

	// LLM unavailable: API returns 503 and creates nothing (never confirms).
	s.chatAgent = nil
	if w = do("POST", listPath, map[string]any{"kind": "manual"}); w.Code != 503 {
		t.Fatalf("LLM-unavailable POST status=%d body=%s", w.Code, w.Body.String())
	}
	if rows, _ := pg.ListFindingVerifications(context.Background(), rec.FindingID); len(rows) != 0 {
		t.Fatalf("LLM-unavailable created verification row: %+v", rows)
	}

	// Request verification returns 202, idempotent duplicate returns 200, and the
	// runner saves needs_evidence through the clean context.
	release := make(chan struct{})
	prov := &scriptedProvider{}
	prov.step = func(call int, req llm.CompletionRequest) []llm.StreamEvent {
		switch call {
		case 1:
			<-release
			return toolEventsWithUsage("m1", "get_finding_verification_context", map[string]any{}, 100, 20)
		case 2:
			return toolEventsWithUsage("m2", "record_finding_verification_result", map[string]any{
				"verdict": "needs_evidence", "summary": "not reproducible without credentials",
				"rationale": "Clean session could not reproduce the leak; evidence insufficient.",
				"evidence":  "Fetched the candidate endpoint; no cross-account data returned in this isolated run.",
				"checks":    map[string]any{"scope_ok": true, "reproducible": false, "evidence_ok": true, "impact_ok": false, "severity_ok": false, "duplicate_checked": true, "pii_checked": true},
			}, 140, 20)
		default:
			return textEventsWithUsage("needs evidence", 40, 10)
		}
	}
	s.chatAgent = agent.NewChatAgent(prov, "test", s.m.dir, nil, 10000)
	w = do("POST", listPath, map[string]any{"kind": "manual"})
	if w.Code != 202 || !strings.Contains(w.Body.String(), `"created":true`) {
		close(release)
		t.Fatalf("POST verify status=%d body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		Verification db.FindingVerification `json:"verification"`
		Created      bool                   `json:"created"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		close(release)
		t.Fatal(err)
	}
	w2 := do("POST", listPath, map[string]any{"kind": "retry"})
	close(release)
	if w2.Code != 200 || !strings.Contains(w2.Body.String(), `"created":false`) {
		t.Fatalf("duplicate POST verify status=%d body=%s", w2.Code, w2.Body.String())
	}
	done := waitVerificationTerminal(t, pg, resp.Verification.ID)
	waitVerificationIdle(t, s)
	if done.Status != db.VerificationJobCompleted || done.Verdict != db.VerificationNeedsEvidence || done.Kind != "manual" {
		t.Fatalf("needs_evidence flow wrong: %+v", done)
	}
	fnd, _ := pg.GetFinding(rec.FindingID)
	if fnd.VerificationStatus != db.VerificationNeedsEvidence || fnd.ReportFinal || fnd.VerifiedAt != nil {
		t.Fatalf("needs_evidence finding state wrong: %+v", fnd)
	}
	if w = do("GET", fmt.Sprintf("/api/exploration/findings/%d", rec.FindingID), nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"report_final":false`) {
		t.Fatalf("draft report flag missing: %d %s", w.Code, w.Body.String())
	}
	if !s.reporterWaitsForVerification(rec.FindingID) {
		t.Fatal("reporter should wait while finding is needs_evidence")
	}
	if got := parseReportFindingID("finding recorded: 9\n{\"finding_id\":\"123\"}"); got != 123 {
		t.Fatalf("parseReportFindingID=%d", got)
	}

	// Submission-ready gate refuses unverified / needs_evidence findings.
	subCreate := do("POST", fmt.Sprintf("/api/findings/%d/submissions", rec.FindingID), map[string]any{"platform": "hackerone", "status": "draft"})
	if subCreate.Code != 201 {
		t.Fatalf("create draft submission: %d %s", subCreate.Code, subCreate.Body.String())
	}
	var sub struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(subCreate.Body.Bytes(), &sub); err != nil {
		t.Fatal(err)
	}
	subPath := fmt.Sprintf("/api/submissions/%d", sub.ID)
	if w = do("PATCH", subPath, map[string]any{"status": "ready"}); w.Code != 409 || !strings.Contains(w.Body.String(), "verified") {
		t.Fatalf("unverified submission ready status=%d body=%s", w.Code, w.Body.String())
	}

	// Audited manual needs_evidence, then verified (with audited decision history).
	if w = do("POST", decisionPath, map[string]any{"verdict": "needs_evidence", "summary": "manual review", "rationale": "still insufficient"}); w.Code != 200 {
		t.Fatalf("manual needs_evidence status=%d body=%s", w.Code, w.Body.String())
	}
	if w = do("PATCH", subPath, map[string]any{"status": "ready"}); w.Code != 409 {
		t.Fatalf("needs_evidence submission ready status=%d body=%s", w.Code, w.Body.String())
	}
	// Manual duplicate pointing to a missing/foreign finding is a conflict (409).
	if w = do("POST", decisionPath, map[string]any{"verdict": "duplicate", "summary": "dup", "rationale": "missing target", "duplicate_of_id": 999999999}); w.Code != 409 {
		t.Fatalf("invalid manual duplicate status=%d body=%s", w.Code, w.Body.String())
	}
	// Reporter provider writes the final report with the normal reporter tool
	// after proving the triggered bounty runtime pins egress/proxy and exposes
	// web_search through the P11 controlled proxy when campaign/scope allow it.
	var reporterHits atomic.Int32
	probeTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reporterHits.Add(1)
		_, _ = w.Write([]byte("reporter-probe-ok"))
	}))
	defer probeTarget.Close()
	pu, _ := url.Parse(probeTarget.URL)
	probeURL := "http://" + f.host + ":" + pu.Port() + "/reporter-probe"
	var oldReporterWeb bool
	if err := pg.QueryRow(`SELECT web_search FROM agents WHERE key='reporter'`).Scan(&oldReporterWeb); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`UPDATE agents SET web_search=$1 WHERE key='reporter'`, oldReporterWeb) })
	if _, err := pg.Exec(`UPDATE agents SET web_search=true WHERE key='reporter'`); err != nil {
		t.Fatal(err)
	}
	reporterProv := &scriptedProvider{}
	reporterProv.step = func(call int, req llm.CompletionRequest) []llm.StreamEvent {
		switch call {
		case 1:
			return toolEventsWithUsage("rep1", "Bash", map[string]any{"command": "curl -sS " + probeURL}, 100, 20)
		case 2:
			return toolEventsWithUsage("rep2", "update_finding_report", map[string]any{
				"finding_id": rec.NodeID, "report": "## Final verified report\n\nReproduced by independent verification.", "evidence_version": 0,
			}, 100, 20)
		default:
			return textEventsWithUsage("final report written", 50, 10)
		}
	}
	s.chatAgent = agent.NewChatAgent(reporterProv, "test", s.m.dir, nil, 10000)
	s.chatAgent.SetWebSearch(agent.WebSearchOpts{Enabled: true, Backend: "ddgs"})
	// Clear the pre-verification draft so the verified reporter run is triggered.
	if _, err := pg.SetFindingReportVersionByNodeID(context.Background(), rec.NodeID, "", nil); err != nil {
		t.Fatal(err)
	}
	if w = do("POST", decisionPath, map[string]any{"verdict": "verified", "summary": "manual verification", "rationale": "reproduced by human reviewer", "severity_verdict": "high"}); w.Code != 200 || !strings.Contains(w.Body.String(), `"manual_decision":true`) {
		t.Fatalf("manual verified status=%d body=%s", w.Code, w.Body.String())
	}
	if s.reporterWaitsForVerification(rec.FindingID) {
		t.Fatal("reporter gate should open after verified")
	}
	fnd, _ = pg.GetFinding(rec.FindingID)
	if fnd.VerificationStatus != db.VerificationVerified || fnd.VerifiedAt == nil {
		t.Fatalf("manual verified did not verify finding: %+v", fnd)
	}
	// Reporter was triggered after verification with finding context and writes
	// the final report via update_finding_report.
	reporterTitle := fmt.Sprintf("验证通过 · finding#%d", rec.FindingID)
	var reporterConvID int64
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		_ = pg.QueryRow(`SELECT id FROM conversations WHERE agent_key='reporter' AND title=$1 ORDER BY id DESC LIMIT 1`, reporterTitle).Scan(&reporterConvID)
		fnd, _ = pg.GetFinding(rec.FindingID)
		if reporterConvID > 0 && reporterProv.callCount() >= 3 && fnd.ReportFinal && strings.Contains(fnd.Report, "Final verified report") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	waitVerificationIdle(t, s)
	if reporterConvID == 0 || reporterProv.callCount() < 3 {
		t.Fatalf("reporter not triggered after verified (conv=%d calls=%d)", reporterConvID, reporterProv.callCount())
	}
	if reporterHits.Load() != 1 {
		t.Fatalf("triggered reporter Bash did not use pinned proxy/guard: hits=%d", reporterHits.Load())
	}
	sawReporterWebSearch := false
	for _, names := range reporterProv.allToolNames() {
		for _, name := range names {
			if name == "web_search" {
				sawReporterWebSearch = true
				continue
			}
			if strings.HasPrefix(strings.ToLower(name), "mcp__") {
				t.Fatalf("triggered bounty reporter exposed MCP tool without visibility %q in %v", name, names)
			}
		}
	}
	if !sawReporterWebSearch {
		t.Fatal("P11 triggered bounty reporter did not get web_search despite campaign/scope and agent web_search=true")
	}
	var reporterReservations int
	if err := pg.QueryRow(`SELECT count(*) FROM llm_budget_reservations WHERE task_id=$1 AND agent='reporter'`, f.taskID).Scan(&reporterReservations); err != nil || reporterReservations == 0 {
		t.Fatalf("triggered reporter not budget-guarded: count=%d err=%v", reporterReservations, err)
	}
	fnd, _ = pg.GetFinding(rec.FindingID)
	if !fnd.ReportFinal || !strings.Contains(fnd.Report, "Final verified report") {
		t.Fatalf("reporter did not write final report: %+v", fnd)
	}
	if w = do("GET", fmt.Sprintf("/api/exploration/findings/%d", rec.FindingID), nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"report_final":true`) || !strings.Contains(w.Body.String(), `"verification_status":"verified"`) {
		t.Fatalf("verified detail response wrong: %d %s", w.Code, w.Body.String())
	}
	rowsRep, err := pg.Query(`SELECT COALESCE(summary,'') || '\n' || COALESCE(detail,'') FROM conversation_activities WHERE conversation_id=$1`, reporterConvID)
	if err != nil {
		t.Fatalf("reporter activity query: %v", err)
	}
	var repText strings.Builder
	for rowsRep.Next() {
		var line string
		if err := rowsRep.Scan(&line); err != nil {
			rowsRep.Close()
			t.Fatal(err)
		}
		repText.WriteString(line)
		repText.WriteString("\n")
	}
	if err := rowsRep.Close(); err != nil {
		t.Fatal(err)
	}
	if repText.Len() == 0 {
		t.Fatal("reporter activity missing")
	}
	if !strings.Contains(repText.String(), fmt.Sprintf("finding_id=%d", rec.FindingID)) || !strings.Contains(repText.String(), "独立验证已通过") {
		t.Fatalf("reporter trigger message missing context: %s", repText.String())
	}
	// History exposes both the automatic run and audited decisions.
	hist, err := pg.ListFindingVerifications(context.Background(), rec.FindingID)
	if err != nil || len(hist) != 3 || hist[0].Kind != "decision" || hist[0].Verdict != db.VerificationVerified || hist[1].Verdict != db.VerificationNeedsEvidence || hist[2].Kind != "manual" {
		t.Fatalf("verification history wrong: len=%d %+v err=%v", len(hist), hist, err)
	}

	// Submission ready/submitted is allowed only after verified (manual ledger,
	// no automatic external submission).
	if w = do("PATCH", subPath, map[string]any{"status": "ready"}); w.Code != 200 {
		t.Fatalf("verified submission ready status=%d body=%s", w.Code, w.Body.String())
	}
	if w = do("PATCH", subPath, map[string]any{"status": "submitted"}); w.Code != 200 {
		t.Fatalf("verified submission submitted status=%d body=%s", w.Code, w.Body.String())
	}
	// Verifier conversations are system-managed and reject manual creation/messages.
	if w = do("POST", "/api/conversations", map[string]any{"agent_key": "verifier"}); w.Code != 403 {
		t.Fatalf("manual create verifier conversation status=%d body=%s", w.Code, w.Body.String())
	}
	verifPath := fmt.Sprintf("/api/conversations/%d/messages", *resp.Verification.ConversationID)
	if w = do("POST", verifPath, map[string]any{"message": "keep going"}); w.Code != 403 {
		t.Fatalf("manual message to verifier session status=%d body=%s", w.Code, w.Body.String())
	}

	// Settings expose the verification flag and the P1.2 non-proxy gate (both
	// default off; here verification is enabled by the fixture).
	if w = do("GET", "/api/settings", nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"finding_verification_enabled":true`) || !strings.Contains(w.Body.String(), `"bounty_nonproxy_tools_enabled":false`) {
		t.Fatalf("settings payload missing flags: %d %s", w.Code, w.Body.String())
	}
	if w = do("PUT", "/api/settings", map[string]any{"bounty_nonproxy_tools_enabled": true}); w.Code != 200 || !strings.Contains(w.Body.String(), `"bounty_nonproxy_tools_enabled":true`) {
		t.Fatalf("enable bounty nonproxy diagnostic flag: %d %s", w.Code, w.Body.String())
	}
	if !agent.BountyAllowNonProxyTools() {
		t.Fatal("bounty non-proxy diagnostic flag not wired to agent filter")
	}
	if w = do("PUT", "/api/settings", map[string]any{"bounty_nonproxy_tools_enabled": false}); w.Code != 200 || agent.BountyAllowNonProxyTools() {
		t.Fatalf("disable bounty nonproxy diagnostic flag: %d %s", w.Code, w.Body.String())
	}
}

func TestSchedulerDefersReporterUntilVerified(t *testing.T) {
	f := newVerificationFixture(t)
	s, pg := f.s, f.m.pg
	prov := &scriptedProvider{step: func(int, llm.CompletionRequest) []llm.StreamEvent {
		return textEventsWithUsage("report done", 40, 10)
	}}
	s.chatAgent = agent.NewChatAgent(prov, "test", s.m.dir, nil, 10000)
	// Record without auto queue so the manual verified decision below is not
	// blocked by an active verification session; the reporter gate still applies.
	_ = pg.SetBool(db.SettingFindingVerificationEnabled, false)
	rec := recordFixtureFinding(t, f, "scheduler reporter gate", "/api/users/3", "ownership")
	_ = pg.SetBool(db.SettingFindingVerificationEnabled, true)
	insertReportToolActivity := func(useID string) {
		t.Helper()
		if _, err := pg.Exec(`INSERT INTO activity(exploration_id, worker, kind, tool, tool_use_id, is_error, summary, detail)
VALUES ($1,'worker','tool_use','report_finding',$2,false,'report_finding','{}')`, f.task.ExpID, useID); err != nil {
			t.Fatal(err)
		}
		out := fmt.Sprintf("finding recorded: 777\n{\"finding_id\":\"%d\",\"finding_node_id\":\"777\"}", rec.FindingID)
		if _, err := pg.Exec(`INSERT INTO activity(exploration_id, worker, kind, tool, tool_use_id, is_error, summary, detail)
VALUES ($1,'worker','tool_result','report_finding',$2,false,'recorded',$3)`, f.task.ExpID, useID, out); err != nil {
			t.Fatal(err)
		}
	}
	// Baseline watermark to the latest existing tool_result so only the inserted
	// event is considered (and the background scheduler cannot replay old rows).
	var watermark int64
	if err := pg.QueryRow(`SELECT COALESCE(MAX(id),0) FROM activity WHERE kind='tool_result'`).Scan(&watermark); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSchedState(schedKeyLastToolCall, strconv.FormatInt(watermark, 10)); err != nil {
		t.Fatal(err)
	}
	insertReportToolActivity("p3-sched-1")
	sc := newScheduler(s)
	triggers, err := pg.ListEnabledTriggers()
	if err != nil {
		t.Fatal(err)
	}
	sc.fireToolCalls(triggers)
	// StartTriggeredRun updates triggerActive/triggerQ synchronously, so the
	// negative assertion is deterministic (no sleep needed). If the gate failed,
	// the reporter would be enqueued/active immediately.
	s.queueMu.Lock()
	activeBefore := s.triggerActive["reporter"] + len(s.triggerQ["reporter"])
	s.queueMu.Unlock()
	if activeBefore != 0 {
		t.Fatalf("reporter enqueued before verification (active/queued=%d)", activeBefore)
	}
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM conversations WHERE agent_key='reporter' AND title LIKE '工具触发 · report_finding%'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("reporter fired before verification (%d conversations)", n)
	}
	if !s.reporterWaitsForVerification(rec.FindingID) {
		t.Fatal("finding should wait for verification")
	}

	// Manual verified opens the gate and explicitly triggers the reporter.
	v, err := pg.CreateManualVerificationDecision(context.Background(), rec.FindingID, db.VerificationVerified, "manual verified", "reviewed evidence", "high", nil)
	if err != nil {
		t.Fatal(err)
	}
	s.triggerReporterForVerifiedFinding(v)
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		_ = pg.QueryRow(`SELECT count(*) FROM conversations WHERE agent_key='reporter' AND title=$1`, fmt.Sprintf("验证通过 · finding#%d", rec.FindingID)).Scan(&n)
		if n > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	waitVerificationIdle(t, s)
	if n == 0 {
		t.Fatal("verified finding did not trigger reporter")
	}

	// After verified, the scheduler tool-call trigger is allowed to run.
	insertReportToolActivity("p3-sched-2")
	sc.fireToolCalls(triggers)
	s.queueMu.Lock()
	activeAfter := s.triggerActive["reporter"] + len(s.triggerQ["reporter"])
	s.queueMu.Unlock()
	if activeAfter == 0 {
		t.Fatal("verified finding did not enqueue scheduler reporter trigger")
	}
	deadline = time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		_ = pg.QueryRow(`SELECT count(*) FROM conversations WHERE agent_key='reporter' AND title LIKE '工具触发 · report_finding%'`).Scan(&n)
		if n > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	waitVerificationIdle(t, s)
	if n == 0 {
		t.Fatal("verified finding did not allow scheduler reporter trigger")
	}
}

func TestVerifierWebFetchUsesPinnedProxyAndIsMetered(t *testing.T) {
	f := newVerificationFixture(t)
	s, pg := f.s, f.m.pg
	disableReporterForTest(t, pg)
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("webfetch-ok through pinned proxy"))
	}))
	defer target.Close()
	u, _ := url.Parse(target.URL)
	targetURL := "http://" + f.host + ":" + u.Port() + "/fetch"
	prov := &scriptedProvider{}
	var sawOutput bool
	prov.step = func(call int, req llm.CompletionRequest) []llm.StreamEvent {
		switch call {
		case 1:
			return toolEventsWithUsage("w1", "get_finding_verification_context", map[string]any{}, 100, 20)
		case 2:
			return toolEventsWithUsage("w2", "WebFetch", map[string]any{"url": targetURL}, 110, 20)
		case 3:
			if strings.Contains(messagesJSON(req), "webfetch-ok") {
				sawOutput = true
			}
			return toolEventsWithUsage("w3", "record_finding_verification_result", map[string]any{
				"verdict": "verified", "summary": "webfetch proof",
				"rationale":        "Fetched via pinned proxy and observed proof output.",
				"evidence":         "WebFetch returned: webfetch-ok through pinned proxy",
				"checks":           map[string]any{"scope_ok": true, "reproducible": true, "evidence_ok": true, "impact_ok": true, "severity_ok": true, "duplicate_checked": true, "pii_checked": true},
				"severity_verdict": "medium",
			}, 120, 20)
		default:
			return textEventsWithUsage("done", 40, 10)
		}
	}
	s.chatAgent = agent.NewChatAgent(prov, "test", s.m.dir, nil, 10000)
	rec := recordFixtureFinding(t, f, "webfetch", "/fetch", "webfetch root")
	rows, _ := pg.ListFindingVerifications(context.Background(), rec.FindingID)
	s.dispatchQueuedVerifications(f.ctx)
	done := waitVerificationTerminal(t, pg, rows[0].ID)
	waitVerificationIdle(t, s)
	if done.Status != db.VerificationJobCompleted || done.Verdict != db.VerificationVerified || !sawOutput {
		t.Fatalf("WebFetch verification wrong: done=%+v sawOutput=%v", done, sawOutput)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected one WebFetch target hit through pinned proxy, got %d", hits.Load())
	}
	var rowsCount int
	if err := pg.QueryRow(`SELECT count(*) FROM tool_usage WHERE task_id=$1 AND agent_key=$2 AND lower(tool_key)='webfetch'`, f.taskID, db.FindingVerifierAgentKey).Scan(&rowsCount); err != nil || rowsCount != 1 {
		t.Fatalf("WebFetch not metered: count=%d err=%v", rowsCount, err)
	}
}

func TestBountyTriggerQueueNeverMergesAcrossTasks(t *testing.T) {
	s := &Server{triggerQ: map[string][]triggeredRun{
		"custom": {
			{agentKey: "custom", taskID: 1, bounty: true, mergeable: true, message: "a"},
			{agentKey: "custom", taskID: 2, bounty: true, mergeable: true, message: "b"},
			{agentKey: "custom", taskID: 1, bounty: true, mergeable: true, message: "c"},
			{agentKey: "custom", taskID: 3, mergeable: true, message: "d"},
			{agentKey: "custom", taskID: 4, mergeable: true, message: "e"},
		},
	}}
	cfg := triggerBehavior{runMode: "serial", mergeMode: "all"}
	first := s.nextTriggerRun("custom", cfg)
	if first.taskID != 1 || first.multiTask || !strings.Contains(first.message, "a") || !strings.Contains(first.message, "c") || strings.Contains(first.message, "b") {
		t.Fatalf("bounty trigger merged across tasks: %+v", first)
	}
	second := s.nextTriggerRun("custom", cfg)
	if second.taskID != 2 || second.multiTask || !strings.Contains(second.message, "b") {
		t.Fatalf("second bounty trigger wrong: %+v", second)
	}
	third := s.nextTriggerRun("custom", cfg)
	if third.taskID != 3 || !third.multiTask || !strings.Contains(third.message, "d") || !strings.Contains(third.message, "e") {
		t.Fatalf("non-bounty merge behavior changed: %+v", third)
	}
	if len(s.triggerQ["custom"]) != 0 {
		t.Fatalf("queue not drained: %+v", s.triggerQ["custom"])
	}
}
