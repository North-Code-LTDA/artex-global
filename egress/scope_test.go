package egress

import (
	"net"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestCheckTargetScopeResolvedExclusionsAndLiteralIPs(t *testing.T) {
	p := &Policy{
		Scope: Scope{
			Domains:  []string{"example.com"},
			Networks: []*net.IPNet{mustCIDR(t, "203.0.113.0/24")},
		},
		Exclusions: []db.PolicyExclusion{
			{Type: "subdomain", Value: "excluded.example.com"},
			{Type: "ip", Value: "203.0.113.9"},
			{Type: "cidr", Value: "198.51.100.0/24"},
			{Type: "url", Value: "https://example.com/admin"},
		},
	}
	if err := p.CheckTargetScope("api.example.com", "/", "https://api.example.com/", nil); err != nil {
		t.Fatalf("in-scope host rejected: %v", err)
	}
	if err := p.CheckTargetScope("excluded.example.com", "/", "", nil); err == nil {
		t.Fatal("subdomain exclusion not enforced")
	}
	if err := p.CheckTargetScope("evil.org", "/", "", nil); err == nil {
		t.Fatal("out-of-scope host accepted")
	}
	if err := p.CheckTargetScope("example.com", "/admin", "https://example.com/admin", nil); err == nil {
		t.Fatal("url exclusion not enforced")
	}
	if err := p.CheckTargetScopeResolved("api.example.com", "/", "", []net.IP{net.ParseIP("203.0.113.9")}); err == nil {
		t.Fatal("resolved IP exclusion not enforced")
	}
	if err := p.CheckTargetScopeResolved("api.example.com", "/", "", []net.IP{net.ParseIP("198.51.100.10")}); err == nil {
		t.Fatal("resolved CIDR exclusion not enforced")
	}
	if err := p.CheckTargetScopeResolved("api.example.com", "/", "", []net.IP{net.ParseIP("192.0.2.10")}); err != nil {
		t.Fatalf("domain in scope should allow non-excluded resolved IP: %v", err)
	}
	if err := p.CheckTargetScope("203.0.113.5", "/", "", nil); err != nil {
		t.Fatalf("literal in-scope IP rejected: %v", err)
	}
	if err := p.CheckTargetScope("203.0.113.9", "/", "", nil); err == nil {
		t.Fatal("excluded literal IP accepted")
	}
	if err := p.CheckTargetScope("192.0.2.1", "/", "", nil); err == nil {
		t.Fatal("out-of-scope literal IP accepted")
	}
	if !p.HasIPExclusions() {
		t.Fatal("HasIPExclusions should be true")
	}
	if (&Policy{}).HasIPExclusions() {
		t.Fatal("empty policy has no IP exclusions")
	}
}

func TestCheckTargetScopeNilPolicyFailsClosed(t *testing.T) {
	var p *Policy
	if err := p.CheckTargetScope("example.com", "/", "", nil); err == nil {
		t.Fatal("nil policy must fail closed")
	}
}

func mustCIDR(t *testing.T, s string) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}
