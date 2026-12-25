package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestServerEgressProxyPinnedRedirectsAndKillSwitch(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	suffix := time.Now().UnixNano()
	coID, _, err := m.pg.Companies().UpsertCompany(fmt.Sprintf("P1.1 Proxy Co %d", suffix), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Companies().DeleteCompanyWithAssets(coID, true) })
	if _, _, _, errs := m.pg.Companies().AddScope(coID, []string{"allowed.example", "127.0.0.1/32"}, "p1.1 test"); len(errs) > 0 {
		t.Fatalf("AddScope: %v", errs)
	}
	prog, err := m.pg.CreateProgram(db.ProgramCreateInput{CompanyID: coID, Name: "P1.1 Proxy Prog"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProgram(prog.ID) })
	pol, err := m.pg.CreatePolicy(prog.ID, db.PolicyInput{
		Name:       "P1.1 Proxy Policy",
		Exclusions: []db.PolicyExclusion{{Type: "subdomain", Value: "excluded.allowed.example"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeletePolicy(pol.ID) })
	camp, err := m.pg.CreateCampaign(db.CampaignCreateInput{
		ProgramID: prog.ID, PolicyID: pol.ID, Name: "P1.1 Proxy Camp",
		Budget: db.Budget{TimeSeconds: 3600, MaxTokens: 100000},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteCampaign(camp.ID) })
	task, err := m.CreateTaskWithOptions("bounty proxy", "hunt", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeBounty, CampaignID: &camp.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	t.Cleanup(func() {
		_ = m.pg.SetBool(settingEgressKillSwitch, false)
		_ = m.pg.SetBool(settingEgressGuardEnabled, true)
	})
	_ = m.pg.SetBool(settingEgressKillSwitch, false)
	_ = m.pg.SetBool(settingEgressGuardEnabled, true)

	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write([]byte("proxy-ok:" + r.Host))
		case "/redir-out":
			http.Redirect(w, r, "http://evil.example/steal", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)
	upPort := upURL.Port()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.egressResolver = fakeEgressResolver{
		"api.allowed.example":      {net.ParseIP("127.0.0.1")},
		"excluded.allowed.example": {net.ParseIP("127.0.0.1")},
		"evil.example":             {net.ParseIP("192.0.2.20")},
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	proxyURL, caFile, ok := s.taskEgressProxyURL(tid)
	if !ok {
		t.Fatal("task egress proxy URL unavailable")
	}
	pu, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("invalid proxy CA")
	}
	client := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(pu),
			TLSClientConfig:   &tls.Config{RootCAs: pool},
			DisableKeepAlives: true,
		},
	}
	get := func(rawURL string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", rawURL, nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("request %s failed: %v", rawURL, err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	// Allowed in-scope host: resolved by fake resolver, dialed at pinned 127.0.0.1.
	code, body := get("http://api.allowed.example:" + upPort + "/ok")
	if code != 200 || body != "proxy-ok:api.allowed.example:"+upPort {
		t.Fatalf("allowed proxy request = %d %q", code, body)
	}
	// Excluded host denied by policy.
	if code, body = get("http://excluded.allowed.example:" + upPort + "/ok"); code != 403 || !strings.Contains(body, "excluded") {
		t.Fatalf("excluded host = %d %q", code, body)
	}
	// Out-of-scope host denied by policy (before dialing).
	if code, _ = get("http://evil.example:" + upPort + "/ok"); code != 403 {
		t.Fatalf("out-of-scope host status = %d, want 403", code)
	}
	// Redirect to out-of-scope host is blocked before relaying 3xx.
	before := upstreamHits.Load()
	if code, body = get("http://api.allowed.example:" + upPort + "/redir-out"); code != 403 || !strings.Contains(body, "redirect blocked") {
		t.Fatalf("out-of-scope redirect = %d %q", code, body)
	}
	if upstreamHits.Load() != before+1 {
		t.Fatal("unexpected upstream hit count around redirect block")
	}
	// Kill switch blocks proxied requests too.
	t.Cleanup(func() { _ = m.pg.SetBool(settingEgressKillSwitch, false) })
	if err := m.pg.SetBool(settingEgressKillSwitch, true); err != nil {
		t.Fatal(err)
	}
	if code, body = get("http://api.allowed.example:" + upPort + "/ok"); code != 403 || !strings.Contains(body, "kill switch") {
		t.Fatalf("kill switch proxy response = %d %q", code, body)
	}
	_ = m.pg.SetBool(settingEgressKillSwitch, false)
	// Diagnostic guard-disabled mode allows target through the same pinned proxy.
	t.Cleanup(func() { _ = m.pg.SetBool(settingEgressGuardEnabled, true) })
	if err := m.pg.SetBool(settingEgressGuardEnabled, false); err != nil {
		t.Fatal(err)
	}
	if code, _ = get("http://api.allowed.example:" + upPort + "/ok"); code != 200 {
		t.Fatalf("guard-disabled proxy status = %d, want 200", code)
	}
}
