package egress

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

type fakeResolver map[string][]net.IP

func (f fakeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	ips, ok := f[host]
	if !ok {
		return nil, errors.New("nxdomain")
	}
	out := make([]net.IPAddr, 0, len(ips))
	for _, ip := range ips {
		out = append(out, net.IPAddr{IP: ip})
	}
	return out, nil
}

func testPolicy() *Policy {
	_, cidr, _ := net.ParseCIDR("203.0.113.0/24")
	return &Policy{
		Scope: Scope{
			Domains:  []string{"example.com"},
			Networks: []*net.IPNet{cidr},
			IPs:      []net.IP{net.ParseIP("198.51.100.7")},
		},
		Exclusions: []db.PolicyExclusion{{Type: "subdomain", Value: "oos.example.com"}},
		Resolver: fakeResolver{
			"api.example.com":    {net.ParseIP("203.0.113.10")},
			"evil.com":           {net.ParseIP("192.0.2.20")},
			"oos.example.com":    {net.ParseIP("203.0.113.30")},
			"rebind.example.com": {net.ParseIP("127.0.0.1")},
			"mixed.example.com":  {net.ParseIP("203.0.113.40"), net.ParseIP("10.0.0.1")},
			"meta.example.com":   {net.ParseIP("169.254.169.254")},
		},
	}
}

func TestScopeExclusionsDNSAndForbiddenIPs(t *testing.T) {
	e := NewEngine()
	p := testPolicy()
	now := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)
	check := func(host, method string) Decision {
		return e.Check(context.Background(), 1, p, Target{Host: host, Method: method}, method, now)
	}
	if d := check("api.example.com", "GET"); !d.Allowed {
		t.Fatalf("in-scope domain denied: %+v", d)
	}
	if d := check("evil.com", "GET"); d.Allowed {
		t.Fatalf("out-of-scope host allowed: %+v", d)
	}
	if d := check("oos.example.com", "GET"); d.Allowed {
		t.Fatalf("excluded subdomain allowed: %+v", d)
	}
	if d := check("rebind.example.com", "GET"); d.Allowed {
		t.Fatalf("DNS rebinding to loopback allowed: %+v", d)
	}
	if d := check("mixed.example.com", "GET"); d.Allowed {
		t.Fatalf("host resolving to private IP allowed: %+v", d)
	}
	if d := check("meta.example.com", "GET"); d.Allowed {
		t.Fatalf("metadata IP allowed: %+v", d)
	}
	// Explicit IP scope authorizes private CIDR/IP.
	p.Scope.Networks = append(p.Scope.Networks, &net.IPNet{IP: net.ParseIP("127.0.0.0"), Mask: net.CIDRMask(8, 32)})
	if d := check("rebind.example.com", "GET"); !d.Allowed {
		t.Fatalf("explicitly authorized loopback denied: %+v", d)
	}
}

func TestMethodsWindowRateAndConcurrency(t *testing.T) {
	e := NewEngine()
	p := testPolicy()
	now := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC) // Thursday
	getOnly := []string{"GET"}
	p.AllowedMethods = &getOnly
	if d := e.Check(context.Background(), 1, p, Target{Host: "api.example.com", Method: "GET"}, "GET", now); !d.Allowed {
		t.Fatalf("allowed GET denied: %+v", d)
	}
	if d := e.Check(context.Background(), 1, p, Target{Host: "api.example.com", Method: "POST"}, "POST", now); d.Allowed {
		t.Fatalf("disallowed POST allowed: %+v", d)
	}
	p.AllowedMethods = nil
	p.Window = db.PolicyWindow{Timezone: "UTC", DaysOfWeek: []string{"mon"}, DailyStart: "09:00", DailyEnd: "18:00"}
	if d := e.Check(context.Background(), 1, p, Target{Host: "api.example.com"}, "GET", now); d.Allowed {
		t.Fatalf("outside days_of_week allowed: %+v", d)
	}
	p.Window = db.PolicyWindow{Timezone: "UTC", DailyStart: "09:00", DailyEnd: "18:00"}
	if d := e.Check(context.Background(), 1, p, Target{Host: "api.example.com"}, "GET", now); !d.Allowed {
		t.Fatalf("inside daily window denied: %+v", d)
	}
	p.Window = db.PolicyWindow{}
	rps := 2.0
	p.RateLimits = []db.RateLimitRule{{Target: "host", TargetValue: "example.com", RequestsPerSecond: &rps}}
	for i := 0; i < 2; i++ {
		if d := e.Check(context.Background(), 2, p, Target{Host: "api.example.com"}, "GET", now); !d.Allowed {
			t.Fatalf("within rate limit call %d denied: %+v", i, d)
		}
	}
	if d := e.Check(context.Background(), 2, p, Target{Host: "api.example.com"}, "GET", now); d.Allowed {
		t.Fatalf("rate limit exceeded allowed: %+v", d)
	}
	p.RateLimits = nil
	mc := 1
	p.RateLimits = []db.RateLimitRule{{Target: "global", MaxConcurrent: &mc}}
	d1 := e.Check(context.Background(), 3, p, Target{Host: "api.example.com"}, "GET", now)
	if !d1.Allowed || d1.Release == nil {
		t.Fatalf("first concurrency slot denied: %+v", d1)
	}
	if d2 := e.Check(context.Background(), 3, p, Target{Host: "api.example.com"}, "GET", now); d2.Allowed {
		t.Fatalf("concurrency limit exceeded allowed: %+v", d2)
	}
	d1.Release()
	if d3 := e.Check(context.Background(), 3, p, Target{Host: "api.example.com"}, "GET", now); !d3.Allowed {
		t.Fatalf("slot not released: %+v", d3)
	}
}

func TestExtractTargetsAndBypass(t *testing.T) {
	targets, err := ExtractTargets("WebFetch", []byte(`{"url":"https://api.example.com/v1/users"}`))
	if err != nil || len(targets) != 1 || targets[0].Host != "api.example.com" || targets[0].Path != "/v1/users" {
		t.Fatalf("webfetch targets=%+v err=%v", targets, err)
	}
	targets, err = ExtractTargets("Bash", []byte(`{"command":"curl -X POST https://api.example.com/login -d x=1"}`))
	if err != nil || len(targets) != 1 || targets[0].Method != "POST" || targets[0].Host != "api.example.com" {
		t.Fatalf("curl targets=%+v err=%v", targets, err)
	}
	if _, err := ExtractTargets("Bash", []byte(`{"command":"curl --noproxy '*' https://api.example.com/"}`)); err == nil {
		t.Fatal("expected proxy bypass command to be rejected")
	}
	if _, err := ExtractTargets("Bash", []byte(`{"command":"unset HTTPS_PROXY; curl https://api.example.com/"}`)); err == nil {
		t.Fatal("expected unset proxy bypass to be rejected")
	}
	if _, err := ExtractTargets("Bash", []byte(`{"command":"curl -s https://api.example.com/"}`)); err != nil {
		t.Fatalf("valid curl rejected: %v", err)
	}
	if _, err := ExtractTargets("Bash", []byte(`{"command":"nc -zv"}`)); err == nil {
		t.Fatal("expected network tool without target to be rejected")
	}
	if targets, err := ExtractTargets("Bash", []byte(`{"command":"ls -la /tmp && grep -R foo ."}`)); err != nil || len(targets) != 0 {
		t.Fatalf("local command unexpectedly blocked: %+v %v", targets, err)
	}
	targets, err = ExtractTargets("mcp__http__fetch", []byte(`{"endpoint":"https://api.example.com/health"}`))
	if err != nil || len(targets) != 1 || targets[0].Host != "api.example.com" {
		t.Fatalf("mcp targets=%+v err=%v", targets, err)
	}
}

func TestExtractTargetsSecurityRegressions(t *testing.T) {
	blocked := []string{
		`bash -c 'cat < /dev/tcp/169.254.169.254/80'`,
		`curl https://api.example.com/; URL=https://evil.com; curl $URL`,
		`curl --proxy "" https://api.example.com/`,
		`HTTP_PROXY= curl https://api.example.com/`,
		`env --unset=HTTPS_PROXY curl https://api.example.com/`,
	}
	for _, cmd := range blocked {
		in, _ := json.Marshal(map[string]string{"command": cmd})
		if _, err := ExtractTargets("Bash", in); err == nil {
			t.Fatalf("expected block for %q", cmd)
		}
	}
	// Absolute path network binary targets are still extracted for policy checks.
	if in, _ := json.Marshal(map[string]string{"command": `/usr/bin/curl https://evil.com/`}); true {
		targets, err := ExtractTargets("Bash", in)
		if err != nil || len(targets) != 1 || targets[0].Host != "evil.com" {
			t.Fatalf("absolute curl targets=%+v err=%v", targets, err)
		}
	}
	// Legitimate local commands and curl with headers/files must not false-positive.
	allowed := []string{
		`python3 exploit.py --flag`,
		`go run main.go`,
		`cat config.json`,
		`curl -H "Authorization: Bearer a.b.c" https://api.example.com/`,
		`curl -d @body.json https://api.example.com/`,
		`curl -o out.json https://api.example.com/`,
	}
	for _, cmd := range allowed {
		in, _ := json.Marshal(map[string]string{"command": cmd})
		targets, err := ExtractTargets("Bash", in)
		if err != nil {
			t.Fatalf("false positive blocking %q: %v", cmd, err)
		}
		for _, tg := range targets {
			if tg.Host != "api.example.com" {
				t.Fatalf("false-positive host %q extracted from %q", tg.Host, cmd)
			}
		}
	}
	// Method extraction variants.
	for _, tc := range []struct{ cmd, want string }{
		{`curl https://api.example.com/x -X POST`, "POST"},
		{`curl --request=DELETE https://api.example.com/x`, "DELETE"},
		{`curl -d a=1 https://api.example.com/x`, "POST"},
		{`wget --post-data=a=1 https://api.example.com/x`, "POST"},
	} {
		in, _ := json.Marshal(map[string]string{"command": tc.cmd})
		targets, err := ExtractTargets("Bash", in)
		if err != nil || len(targets) != 1 || targets[0].Method != tc.want {
			t.Fatalf("%q => targets=%+v err=%v, want method %s", tc.cmd, targets, err, tc.want)
		}
	}
	// JSON method field and MCP command key.
	targets, err := ExtractTargets("mcp__http__call", []byte(`{"url":"HTTPS://api.example.com/x","method":"PUT"}`))
	if err != nil || len(targets) != 1 || targets[0].Method != "PUT" {
		t.Fatalf("json method/url targets=%+v err=%v", targets, err)
	}
	targets, err = ExtractTargets("mcp__shell__run", []byte(`{"command":"curl https://api.example.com/x"}`))
	if err != nil || len(targets) != 1 {
		t.Fatalf("mcp command targets=%+v err=%v", targets, err)
	}
}

func TestScopeExactHostAndFractionalRate(t *testing.T) {
	e := NewEngine()
	_, cidr, _ := net.ParseCIDR("203.0.113.0/24")
	p := &Policy{
		Scope:    Scope{Hosts: []string{"api.example.com"}, Networks: []*net.IPNet{cidr}},
		Resolver: fakeResolver{"api.example.com": {net.ParseIP("203.0.113.10")}, "sub.api.example.com": {net.ParseIP("192.0.2.11")}},
	}
	now := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)
	if d := e.Check(context.Background(), 1, p, Target{Host: "api.example.com"}, "GET", now); !d.Allowed {
		t.Fatalf("exact host denied: %+v", d)
	}
	if d := e.Check(context.Background(), 1, p, Target{Host: "sub.api.example.com"}, "GET", now); d.Allowed {
		t.Fatalf("asset host expanded to subdomain: %+v", d)
	}
	// 0.5 rps permits 1 immediate call, denies another immediately, allows after 2s.
	half := 0.5
	p.RateLimits = []db.RateLimitRule{{Target: "host", TargetValue: "example.com", RequestsPerSecond: &half}}
	q := &Policy{Scope: p.Scope, Resolver: p.Resolver, RateLimits: p.RateLimits}
	if d := e.Check(context.Background(), 2, q, Target{Host: "api.example.com"}, "GET", now); !d.Allowed {
		t.Fatalf("first 0.5rps denied: %+v", d)
	}
	if d := e.Check(context.Background(), 2, q, Target{Host: "api.example.com"}, "GET", now.Add(500*time.Millisecond)); d.Allowed {
		t.Fatalf("0.5rps allowed too early: %+v", d)
	}
	if d := e.Check(context.Background(), 2, q, Target{Host: "api.example.com"}, "GET", now.Add(2*time.Second)); !d.Allowed {
		t.Fatalf("0.5rps not refilled after 2s: %+v", d)
	}
}
