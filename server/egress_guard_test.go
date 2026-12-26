package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

type fakeEgressResolver map[string][]net.IP

func (f fakeEgressResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	ips, ok := f[host]
	if !ok {
		return nil, fmt.Errorf("nxdomain %s", host)
	}
	out := make([]net.IPAddr, 0, len(ips))
	for _, ip := range ips {
		out = append(out, net.IPAddr{IP: ip})
	}
	return out, nil
}

func TestServerCheckEgressBountyScopeKillSwitchAndPentestBypass(t *testing.T) {
	m, err := NewManager(testTempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	suffix := time.Now().UnixNano()
	coID, _, err := m.pg.Companies().UpsertCompany(fmt.Sprintf("P1 Egress Co %d", suffix), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Companies().DeleteCompanyWithAssets(coID, true) })
	if _, _, _, errs := m.pg.Companies().AddScope(coID, []string{"allowed.example", "198.51.100.0/24"}, "p1 test"); len(errs) > 0 {
		t.Fatalf("AddScope: %v", errs)
	}
	prog, err := m.pg.CreateProgram(db.ProgramCreateInput{CompanyID: coID, Name: "P1 Prog"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProgram(prog.ID) })
	pol, err := m.pg.CreatePolicy(prog.ID, db.PolicyInput{
		Name:       "P1 Policy",
		Exclusions: []db.PolicyExclusion{{Type: "subdomain", Value: "excluded.allowed.example"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeletePolicy(pol.ID) })
	camp, err := m.pg.CreateCampaign(db.CampaignCreateInput{
		ProgramID: prog.ID, PolicyID: pol.ID, Name: "P1 Camp",
		Budget: db.Budget{TimeSeconds: 3600, MaxTokens: 100000},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteCampaign(camp.ID) })
	bountyTask, err := m.CreateTaskWithOptions("bounty egress", "hunt", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeBounty, CampaignID: &camp.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(bountyTask.ID, DeleteTaskOptions{}) })
	pentestTask, err := m.CreateTaskWithOptions("pentest egress", "test", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(pentestTask.ID, DeleteTaskOptions{}) })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, testTempDir(t), testTempDir(t), testTempDir(t))
	s.egressResolver = fakeEgressResolver{
		"api.allowed.example":      {net.ParseIP("198.51.100.10")},
		"excluded.allowed.example": {net.ParseIP("198.51.100.11")},
		"rebind.allowed.example":   {net.ParseIP("127.0.0.1")},
		"evil.example":             {net.ParseIP("203.0.113.9")},
		"anything.example":         {net.ParseIP("203.0.113.50")},
	}
	bountyID, _ := strconv.ParseInt(bountyTask.ID, 10, 64)
	pentestID, _ := strconv.ParseInt(pentestTask.ID, 10, 64)
	if _, err := m.pg.Assets().AddAgentScope(pentestID, "root_domain", "anything.example", "p1 pentest scope", "manual"); err != nil {
		t.Fatalf("add pentest task scope: %v", err)
	}
	ctxBounty := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: bountyID, EngagementMode: db.EngagementModeBounty})
	ctxPentest := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: pentestID, EngagementMode: db.EngagementModePentest})
	fetch := func(url string) json.RawMessage {
		b, _ := json.Marshal(map[string]string{"url": url})
		return b
	}
	if ok, reason, rel := s.checkEgress(ctxBounty, "WebFetch", fetch("https://api.allowed.example/v1")); !ok {
		t.Fatalf("allowed egress denied: %s", reason)
	} else if rel != nil {
		rel()
	}
	if ok, _, _ := s.checkEgress(ctxBounty, "WebFetch", fetch("https://excluded.allowed.example/")); ok {
		t.Fatal("policy exclusion allowed")
	}
	if ok, _, _ := s.checkEgress(ctxBounty, "WebFetch", fetch("https://evil.example/")); ok {
		t.Fatal("out-of-scope host allowed")
	}
	if ok, _, _ := s.checkEgress(ctxBounty, "WebFetch", fetch("https://rebind.allowed.example/")); ok {
		t.Fatal("DNS rebinding to loopback allowed")
	}
	if ok, _, _ := s.checkEgress(ctxBounty, "Bash", json.RawMessage(`{"command":"curl --noproxy '*' https://api.allowed.example/"}`)); ok {
		t.Fatal("proxy bypass command allowed")
	}
	if ok, reason, _ := s.checkEgress(ctxPentest, "WebFetch", fetch("https://anything.example/")); !ok {
		t.Fatalf("pentest in-scope egress denied: %s", reason)
	}
	if ok, _, _ := s.checkEgress(ctxPentest, "WebFetch", fetch("https://evil.example/")); ok {
		t.Fatal("pentest out-of-scope target allowed")
	}
	// Fail closed when no task/company scope exists for the engagement.
	noScopeTask, err := m.CreateTaskWithOptions("pentest no scope", "test", db.TaskCreateOptions{EngagementMode: db.EngagementModePentest})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(noScopeTask.ID, DeleteTaskOptions{}) })
	noScopeID, _ := strconv.ParseInt(noScopeTask.ID, 10, 64)
	ctxNoScope := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: noScopeID, EngagementMode: db.EngagementModePentest})
	if ok, _, _ := s.checkEgress(ctxNoScope, "WebFetch", fetch("https://anything.example/")); ok {
		t.Fatal("pentest task without scope must fail closed")
	}
	t.Cleanup(func() {
		_ = m.pg.SetBool(settingEgressKillSwitch, false)
		_ = m.pg.SetBool(settingEgressGuardEnabled, true)
	})
	if err := m.pg.SetBool(settingEgressKillSwitch, true); err != nil {
		t.Fatal(err)
	}
	if ok, _, _ := s.checkEgress(ctxBounty, "WebFetch", fetch("https://api.allowed.example/")); ok {
		t.Fatal("kill switch did not block egress")
	}
	if err := m.pg.SetBool(settingEgressKillSwitch, false); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetBool(settingEgressGuardEnabled, false); err != nil {
		t.Fatal(err)
	}
	if ok, _, _ := s.checkEgress(ctxBounty, "WebFetch", fetch("https://evil.example/")); !ok {
		t.Fatal("disabled guard should allow in diagnostic mode")
	}
}
